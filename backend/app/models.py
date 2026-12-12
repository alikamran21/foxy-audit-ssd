"""ORM models — organizations, the append-only audit_logs hash chain, and per-org policy config."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    CHAR, BigInteger, Boolean, CheckConstraint, Date, DateTime, ForeignKey, Index, Integer, SmallInteger,
    String, Text, UniqueConstraint, func, text,
)
from sqlalchemy.dialects.postgresql import ARRAY, BYTEA, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(Text, nullable=False)   # #591 · TEXT in the database (0001)
    api_key_hash: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False)   # #591 · `organizations_api_key_hash_key`, a constraint
    # Billing / Stripe integration
    plan_tier: Mapped[str | None] = mapped_column(
        String(32), nullable=True, default=None)
    stripe_customer_id: Mapped[str | None] = mapped_column(
        String(255), nullable=True, unique=True, default=None)
    stripe_subscription_id: Mapped[str | None] = mapped_column(
        String(255), nullable=True, default=None)
    # ── Paddle (migration 0062, M2). Deliberately SEPARATE columns rather than a
    #    rename or a shared pair: which processor owns an org is a fact about
    #    that org, and one column holding "whichever processor" cannot answer it.
    #    Stripe has never run here — no key, no payment — so nothing is
    #    dual-written today and the two sets cannot disagree. ──
    paddle_customer_id: Mapped[str | None] = mapped_column(
        String(255), nullable=True, unique=True, default=None)   # ctm_…
    paddle_subscription_id: Mapped[str | None] = mapped_column(
        String(255), nullable=True, default=None)                # sub_…
    subscription_status: Mapped[str | None] = mapped_column(
        String(32), nullable=True, default=None)             # active | past_due | cancelled | incomplete
    # When the subscription FIRST went past_due (migration 0060). The dashboard
    # lock's grace window is measured from here rather than from a billing period
    # boundary, because this is a fact this system owns: it is stamped by the
    # webhook that set the status, and it is not re-stamped by the repeated
    # `customer.subscription.updated` events Stripe sends while it retries — or
    # the window would restart on every retry and never expire. NULL means "we do
    # not know", and an org with no stamp is never locked.
    past_due_since: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None)
    # L49 (migration 0095) · when a Paddle subscription is scheduled to end at its period's end: written by
    # `POST /v1/billing/cancel` from Paddle's answer, and by every subscription state webhook (set when it carries a
    # scheduled cancel, cleared when it does not: the customer resumed in Paddle's portal); a new purchase clears it.
    # It grants and locks nothing: `subscription_status` still decides access, and Paddle's own `subscription.canceled`
    # ends it on the day. It is what lets the dashboard say "Cancels on <date>" after a reload.
    subscription_cancel_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None)
    # L49 rework 1, R2 (migration 0095) · the `occurred_at` of the last Paddle `subscription.*` event applied to this
    # workspace. Paddle delivers at least once and out of order, so a state event older than this changes nothing
    # (recorded `ignored`, reason `stale`): a late event cannot bring back a cancel the customer undid, or move the
    # status backwards. NULL until the first stamped event; an event with no `occurred_at` applies and stamps nothing.
    # Plumbing, not account state: not in the export.
    paddle_state_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None)
    # Key rotation tracking
    key_rotated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None)
    # ── Platform/admin metadata (Phase 4 #1, migration 0011). All nullable/defaulted
    #    so ADD COLUMN is backward-compatible and the running app never breaks. ──
    contact_email: Mapped[str | None] = mapped_column(
        String(320), nullable=True, default=None)            # owner/billing contact
    trial_ends_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None)
    # ── M4a · the manually-approved demo (migration 0064) ────────────────────
    # NULL | "pending" | "approved". NULL is the whole safety property and is
    # never written by anything: it means "this organisation did not arrive
    # through the demo route", which is true of every row that existed before
    # this column and of every org a purchase creates. The trial lock fires only
    # on "approved", so a grandfathered free org cannot be locked BY
    # CONSTRUCTION — no date cutoff, and no count of production rows needed to
    # know it is safe.
    #
    # A pending org cannot capture and cannot read its dashboard. Its
    # `trial_ends_at` stays NULL until approval, which `capture_block` already
    # reads as "not started" rather than "expired" — the clock is deliberately
    # started by the approval, not by the signup.
    #
    # There is NO "rejected" value on purpose. A refusal is already expressible
    # with `suspended` + `suspended_reason`, which every auth channel enforces
    # and which has its own message; inventing a second vocabulary for it would
    # add a reason string to three surfaces for one word of copy. See M4a's
    # report.
    approval_status: Mapped[str | None] = mapped_column(
        String(16), nullable=True, default=None)
    # Card-on-file state for the signup payment gate (P3 §4, migration 0055). The
    # card itself lives at Stripe — these four columns are the answer to "is there
    # one?" plus a display label. Nothing here can be used to charge anybody.
    card_on_file: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false", default=False)
    card_brand: Mapped[str | None] = mapped_column(String(32), nullable=True, default=None)
    card_last4: Mapped[str | None] = mapped_column(String(4), nullable=True, default=None)
    card_added_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None)
    # #564 (migration 0091) · Foxy granted this workspace access without a payment: a staff
    # grant (Set plan, Approve demo, Extend trial) or an evaluation offer staff issued (at
    # signup or redeem). The card gate exempts it (`billing_state.grandfathered`). A purchase
    # clears it (`billing_state.end_grant`, #581); a grant that ended is locked by its own rule (the
    # trial or evaluation lock), which runs before the card gate.
    staff_grant: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false", default=False)
    deleted_at: Mapped[datetime | None] = mapped_column(     # soft delete — never hard-delete an org
        DateTime(timezone=True), nullable=True, default=None)
    # Per-org DASHBOARD IP allow-list (5K) — comma-separated IPs/CIDRs; empty/NULL
    # = no restriction. Enforced on session auth only, never on the SDK key.
    ip_allowlist: Mapped[str | None] = mapped_column(String, nullable=True, default=None)
    suspended: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false")     # staff access hold (independent of Stripe)
    suspended_reason: Mapped[str | None] = mapped_column(
        String(255), nullable=True, default=None)
    monthly_log_quota: Mapped[int | None] = mapped_column(   # NULL = unlimited
        Integer, nullable=True, default=None)
    # A finite, non-billable evaluation allowance. Unlike the monthly marketing
    # quota, this allowance is enforced on ingestion and expires without deleting
    # the tenant's already-created evidence.
    evaluation_offer_id: Mapped[str | None] = mapped_column(
        String(64), nullable=True, default=None)
    evaluation_credit_limit: Mapped[int | None] = mapped_column(
        Integer, nullable=True, default=None)
    evaluation_credits_used: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0")
    evaluation_ends_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None)
    # Opt-in embeddable public trust badge (6C). NULL = no badge; minted on demand,
    # revocable. Resolves the org for the PUBLIC GET /v1/badge/{token}.svg — never
    # exposes org_id/name, only aggregate status. Unique so a token maps to one org.
    public_badge_token: Mapped[str | None] = mapped_column(
        String(64), nullable=True, unique=True, default=None)
    # L55 (0097) · the Proof page's share link: its own token, never the badge's. NULL = no link; minted by
    # POST /v1/account/proof-link, revoked by DELETE (step-up). Resolves the workspace for GET /proof/{token} and
    # GET /v1/proof/shared/{token}, which show its name and each check's result, time and hash, never evidence.
    public_proof_token: Mapped[str | None] = mapped_column(
        String(64), nullable=True, unique=True, default=None)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())


class EvaluationRedemption(Base):
    """One non-billable evaluation redemption, with no plaintext offer code.

    This is platform-only operational data. Tenant-facing status is derived from
    the organization fields, while this table prevents an email from redeeming
    the same campaign repeatedly and gives support an audit trail for issuance.
    """
    __tablename__ = "evaluation_redemptions"
    __table_args__ = (
        UniqueConstraint("offer_id", "email_hash", name="uq_evaluation_offer_email"),
        UniqueConstraint("org_id", name="uq_evaluation_redemption_org"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    offer_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    # NOT A FOREIGN KEY since 0078 (#23): the anti-abuse record outlives its
    # workspace's purge, or the same email could redeem the same offer again.
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), nullable=False)
    email_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    credits_granted: Mapped[int] = mapped_column(Integer, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())


class EvaluationCampaign(Base):
    """Staff-managed evaluation campaign metadata.

    The redemption code is never stored in plaintext. ``code_hash`` uses the
    same deployment pepper as the signup path and is omitted from admin output.
    """
    __tablename__ = "evaluation_campaigns"
    __table_args__ = (
        UniqueConstraint("offer_id", name="uq_evaluation_campaign_offer_id"),
        UniqueConstraint("code_hash", name="uq_evaluation_campaign_code_hash"),
        CheckConstraint("max_redemptions > 0", name="ck_evaluation_campaign_capacity"),
        CheckConstraint("credits > 0", name="ck_evaluation_campaign_credits"),
        CheckConstraint("duration_days > 0", name="ck_evaluation_campaign_days"),
        CheckConstraint("status IN ('active', 'revoked')", name="ck_evaluation_campaign_status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    offer_id: Mapped[str] = mapped_column(
        String(64), index=True, nullable=False)
    label: Mapped[str] = mapped_column(String(128), nullable=False)
    code_hash: Mapped[str] = mapped_column(
        String(64), index=True, nullable=False)
    credits: Mapped[int] = mapped_column(Integer, nullable=False)
    duration_days: Mapped[int] = mapped_column(Integer, nullable=False)
    max_redemptions: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="active")  # active|revoked
    starts_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None)
    ends_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("staff_users.id", ondelete="SET NULL"),
        nullable=True, default=None)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())


class AuditLog(Base):
    __tablename__ = "audit_logs"
    # #546 · every index the migrations built, declared, so an autogenerate proposes dropping none of them and the
    # model reads as the schema (`test_model_declares_the_schema.py` holds the two together).
    __table_args__ = (
        UniqueConstraint("org_id", "seq", name="uq_audit_org_seq"),
        # 0005 · the grading queue's claim scan, over the rows still to grade.
        Index("ix_audit_logs_grading_pending", "created_at",
              postgresql_where=text("grading_status IN ('pending','in_progress')")),
        # 0030 · the per-hash lookup, inside one workspace.
        Index("ix_audit_logs_org_chain_hash", "org_id", "chain_hash"),
        # 0035 · client identity: a retried event is the same row, and a client's sequence is found per workspace.
        Index("uq_audit_org_event_id", "org_id", "event_id", unique=True,
              postgresql_where=text("event_id IS NOT NULL")),
        Index("ix_audit_org_client_seq", "org_id", "client_id", "client_seq"),
        # 0054 · per-workspace time windows (the judge's history among them).
        Index("ix_audit_logs_org_created", "org_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False, index=True)
    seq: Mapped[int] = mapped_column(BigInteger, nullable=False)          # per-org monotonic
    # Client identity makes retries idempotent and lets the verifier detect
    # missing events before they disappear into a batch boundary.
    event_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    # #546 · no index of its own: 0035 indexed it inside `ix_audit_org_client_seq`, never alone.
    client_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    client_seq: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    event_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    commitment_alg: Mapped[str | None] = mapped_column(String(32), nullable=True)
    event_metadata: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    occurred_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    chain_version: Mapped[int] = mapped_column(SmallInteger, nullable=False, server_default="1")
    prompt_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    response_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    token_count: Mapped[int] = mapped_column(Integer, nullable=False)
    policy_tag: Mapped[str] = mapped_column(String(32), nullable=False)
    # Which agent/model produced this interaction (6B). Folded into the chain hash
    # when present (tamper-evident); nullable — pre-6B rows have none.
    agent: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    pii_signals: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    chain_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    # The LOCAL, deterministic verdict decided at ingest, and its digest — which
    # IS bound into the chain from chain_version 4 on. Both nullable and never
    # backfilled: V1–V3 rows were hashed without them and must stay that way.
    local_verdict: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    verdict_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # The AI judge's later, advisory grade. NOT hashed — see schemas.Verdict.
    gemini_verdict: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    # ── durable grading queue (Postgres outbox) ──
    grading_status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="pending")   # pending|in_progress|graded|failed
    grading_attempts: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0")
    grading_started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    graded_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())


class OrganizationSequence(Base):
    """Locked per-org allocator used when the ledger is empty or concurrent."""

    __tablename__ = "org_sequences"

    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True)
    next_seq: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="1")


class AuditEvent(Base):
    """Append-only facts associated with a ledger interaction.

    The original audit_logs.gemini_verdict column is retained as a compatibility
    projection for old clients. New verdicts are also written here so grading
    does not rewrite the evidence event itself.

    #524 · ONE `human_review_resolved` EVENT PER REVIEW, IN THE SCHEMA (0093): a
    partial unique index on `audit_log_id` for the resolution events only, since
    a regrade appends a second `verdict`. `resolve_review`'s row lock still makes
    a second resolve return the standing decision; this refuses a writer that
    skipped the lock.
    """

    __tablename__ = "audit_events"
    __table_args__ = (
        Index("uq_audit_events_review_resolution", "audit_log_id", unique=True,
              postgresql_where=text("event_type = 'human_review_resolved'")),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    audit_log_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("audit_logs.id", ondelete="CASCADE"), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    event_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())


class HumanReview(Base):
    """The queue an escalated verdict lands in — A1's destination (migration 0072).

    An agentic judge that called `flag_for_human_review` returns
    `decision="human_review"` (`qwen_judge.py`), and until this table existed the
    escalation was recorded on the ledger row and received by nobody:
    `worker._grade_one`'s only post-commit branch gates on `policy_breach`, which
    is `False` on an escalation by design.

    ⚠ THE QUEUE AND THE EVIDENCE ARE DELIBERATELY TWO OBJECTS. This row is the
    QUEUE: `status` is mutable so "what is still pending" is one indexed lookup,
    which an append-only log cannot answer cheaply. The human's DECISION is the
    append-only `AuditEvent(event_type="human_review_resolved")` written beside it
    — the tamper-evident half, never rewritten.

    ⚠ AND NEITHER TOUCHES `audit_logs`. `chain.verdict_hash_hex` binds the local,
    SDK-side verdict decided at ingest; that boundary is the whole reason the
    worker may write an AI grade after the row is chained, and a human decision
    arriving later still has to respect it. If resolving could move `chain_hash`,
    every block after it would stop verifying.

    `audit_log_id` is UNIQUE: `_grade_one` is re-entered for the same row after
    `_handle_failure`, so the worker's insert has to be idempotent under retry.

    `note` is the ONE field a human writes freely. It is annotation, not evidence
    — capped, never hashed, and kept out of the resolution event's payload and the
    Compliance Passport. `resolution` is the machine-readable outcome.
    """

    __tablename__ = "human_reviews"
    __table_args__ = (
        UniqueConstraint("audit_log_id", name="uq_human_review_audit_log"),
        Index("ix_human_reviews_org_status_created", "org_id", "status", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False, index=True)
    audit_log_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("audit_logs.id", ondelete="CASCADE"),
        nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="pending")     # pending|resolved
    # confirmed_breach|cleared|policy_gap — null while pending.
    resolution: Mapped[str | None] = mapped_column(String(32), nullable=True)
    # Carried verbatim from the tool call, which `qwen_judge._escalation` already
    # truncated to 300 and clamped to 0-100 — so for a single-judge escalation
    # this width is the SAME bound rather than a second one. It is a real bound
    # only for an escalation that survived `judge.combine`, whose merged reason
    # concatenates two judges' 300 characters; `worker._queue_human_review` says
    # why that is sliced rather than allowed to raise.
    reason: Mapped[str] = mapped_column(String(300), nullable=False)
    risk_score: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0")
    note: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    resolved_by: Mapped[str | None] = mapped_column(String(320), nullable=True)
    # A2 · §4.6(e) (migration 0074). The escalation NOTICE's gate, and it reads a
    # STORED FACT rather than an inference. A1 gated on "did this attempt file
    # the row", which made a dropped notice permanent: every later regrade
    # conflicts on `uq_human_review_audit_log`, files nothing, and stays silent.
    # NULL means nothing has been handed to the sender for this escalation yet,
    # so a regrade announces it; stamped after a successful enqueue, so a full
    # queue leaves it NULL and the escalation stays recoverable.
    #
    # ⚠ "HANDED TO THE SENDER", NOT "DELIVERED". The notice queue is in-process
    # memory and `drain_breach_notices` swallows a send exception by design, so
    # a restart or a wedged provider between the stamp and the send still loses
    # the announcement. Closing that is §4.6(a)'s reconciliation sweep — which
    # this column is what makes queryable.
    notified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)


class AccountAction(Base):
    """Customer-visible audit trail of an org's OWN account actions — key/policy/
    member/MFA/settings changes (P2 · §D). Org-scoped by RLS, mirrors the staff
    admin_actions table but read by the customer, never exposing other tenants."""

    __tablename__ = "account_actions"
    __table_args__ = (
        Index("ix_account_actions_org_created", "org_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False)
    actor_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target: Mapped[str | None] = mapped_column(String(255), nullable=True)
    detail: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())


class SsoConnection(Base):
    """Per-org enterprise SSO (OIDC) connection (P3 · §H). Users whose email
    domain matches are routed to this IdP at login. One per org / per domain."""

    __tablename__ = "sso_connections"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False, unique=True)
    email_domain: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    issuer: Mapped[str] = mapped_column(String(512), nullable=False)
    client_id: Mapped[str] = mapped_column(String(512), nullable=False)
    # #419 · the client secret lives in `client_secret_key_enc`, under the KEK
    # envelope bound to (org_id, "sso"); read it ONLY through
    # `routers.sso.sso_client_secret`. #423 · 0094 dropped the legacy plaintext
    # `client_secret`.
    client_secret_key_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())


class WebhookSubscription(Base):
    """A customer's outbound webhook subscription (P3 · §F) — the worker POSTs a
    signed JSON payload to `url` for each subscribed event. Org-scoped by RLS."""

    __tablename__ = "webhook_subscriptions"
    __table_args__ = (
        Index("ix_webhook_subs_org", "org_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False)
    url: Mapped[str] = mapped_column(String(1024), nullable=False)
    # #419 · the HMAC-SHA256 signing key lives in `signing_key_enc`, under the
    # KEK envelope bound to (org_id, "webhook:<id>"); read it ONLY through
    # `webhook_delivery.webhook_signing_key`. `secret_prefix` is what the list
    # shows (`whsec_1a2b3…`). #423 · 0094 dropped the legacy plaintext `secret`.
    signing_key_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    secret_prefix: Mapped[str | None] = mapped_column(String(16), nullable=True)
    events: Mapped[str] = mapped_column(String(255), nullable=False, server_default="breach")
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    last_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_delivery_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())


class AiSystem(Base):
    """An AI system an organization DECLARES it operates — the inventory the
    evidence is attributed to (R1).

    Content-blind by construction: it records accountable ownership and
    operating context (owner, purpose, provider, model name, environment, data
    classification, risk tier) and never a prompt, a response, or a credential.
    That field list is not arbitrary — it is the shape EU AI Act paperwork asks
    for, which is why this is a product surface rather than a foreign key.

    Two properties are load-bearing and both are enforced elsewhere too:

    * **Declared, never inferred.** Nothing writes this table except a dashboard
      admin registering a system. Foxy must not guess a customer's AI estate;
      an inventory Foxy guessed would not be evidence.
    * **Retired, never deleted.** ``lifecycle_status`` goes to ``retired`` and
      the row stays, because chained evidence already points at this id. There
      is deliberately no DELETE endpoint (see ``routers/systems.py``).

    Org-scoped by RLS (posture A: ENABLE + FORCE + ``org_isolation``, migration
    0068) AND by an explicit ``org_id`` filter in every query — the filter is
    the load-bearing half, RLS is the second layer.

    ``created_by`` is ``ON DELETE SET NULL``: a system outlives the person who
    registered it, so offboarding a user must never remove their systems from
    the inventory.
    """

    __tablename__ = "ai_systems"
    # Unique PER ORG, never globally — two customers may both run a "support-bot".
    #
    # ⚠ And PARTIAL: retired rows are outside it (migration 0069). Retirement is
    # terminal and the documented way back is to declare a new system under the
    # same name, which a total constraint made impossible — the remedy the API's
    # own error message names was refused by the API. A name identifies a system
    # that is CURRENTLY declared; evidence is attributed by id, so two rows
    # sharing a name with only one of them live is never ambiguous downstream.
    __table_args__ = (
        Index("uq_ai_system_org_name_active", "org_id", "name", unique=True,
              postgresql_where=text("lifecycle_status <> 'retired'")),
        Index("ix_ai_systems_org", "org_id"),
        CheckConstraint("data_classification IN ('public', 'internal', 'confidential', 'regulated')", name="ck_ai_system_data_classification"),
        CheckConstraint("environment IN ('development', 'staging', 'production')", name="ck_ai_system_environment"),
        CheckConstraint("lifecycle_status IN ('draft', 'active', 'retired')", name="ck_ai_system_lifecycle_status"),
        CheckConstraint("provider IN ('openai', 'azure_openai', 'anthropic', 'google', 'aws_bedrock', 'self_hosted', 'other')", name="ck_ai_system_provider"),
        CheckConstraint("risk_tier IN ('low', 'medium', 'high', 'critical')", name="ck_ai_system_risk_tier"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"),
        # Named explicitly to match what 0068 created. A bare index=True
        # would have SQLAlchemy call it ix_ai_systems_org_id while the
        # database calls it ix_ai_systems_org — harmless at runtime, and
        # permanent noise in every autogenerate diff after it.
        nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    owner_email: Mapped[str] = mapped_column(String(320), nullable=False)
    purpose: Mapped[str] = mapped_column(String(256), nullable=False)
    provider: Mapped[str] = mapped_column(String(64), nullable=False, server_default="other")
    model_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    environment: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="production")
    data_classification: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="internal")
    risk_tier: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="medium")
    lifecycle_status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="active")
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class ProfileVersion(Base):
    """L66 · F9-1 · one saved version of the Company profile, its only store (migration 0101).

    A version holds one part's whole state after a change: the company's (`scope` 'company') or one declared AI
    system's (`scope` 'system', `system_id` its `ai_systems` id, bare because it is hashed). `version` counts the
    workspace's saves from 1. Each row is chained to the one before it (`app.company_profile.version_hash`, `recipe`
    1), independent of the ledger chain. Declared, never inferred: only a person with the edit right writes here,
    through `routers/company_profile.py`.

    Posture A (ENABLE + FORCE + `org_isolation`) AND an explicit `org_id` filter in every query. The confined role
    may read and append, never rewrite or remove (0101 revokes UPDATE and DELETE).
    """

    __tablename__ = "profile_versions"
    __table_args__ = (
        UniqueConstraint("org_id", "version", name="uq_profile_versions_org_version"),
        CheckConstraint("scope IN ('company', 'system')", name="ck_profile_versions_scope"),
        CheckConstraint("(scope = 'system') = (system_id IS NOT NULL)", name="ck_profile_versions_system_scope"),
        CheckConstraint("version >= 1", name="ck_profile_versions_version"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    scope: Mapped[str] = mapped_column(String(16), nullable=False)
    system_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    body: Mapped[dict] = mapped_column(JSONB, nullable=False)
    actor_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    version_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    recipe: Mapped[int] = mapped_column(SmallInteger, nullable=False, server_default="1")


class OrgPolicy(Base):
    """Per-org compliance policy configuration — Core Requirement #1.

    One row per organization. Created with safe defaults on first GET.
    Non-technical executives update this via PUT /v1/policies; the
    Gemini evaluator reads these flags to adjust its system prompt.

    Tenant-isolated by RLS since 0076 (#6): the standard `app.current_org`
    policy, like `org_sequences`. Every request-path read runs inside
    `_scope_org`. The worker reads this row (the policy config, the judge
    routing) on its BYPASSRLS connection with no scope at all: its only scope,
    `_scope_org` since #420, comes later, for the write-back.
    """
    __tablename__ = "org_policies"
    __table_args__ = (
        CheckConstraint("judge_key_mode IN ('own', 'platform')", name="ck_org_policies_judge_key_mode"),
        CheckConstraint("judge_provider IN ('gemini', 'openai', 'qwen', 'gemini+openai', 'gemini+qwen', 'openai+qwen', 'all', 'both')", name="ck_org_policies_judge_provider"),
    )

    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id"), primary_key=True)
    pii_detection: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    prompt_injection: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    regulated_data_mode: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    max_token_threshold: Mapped[int] = mapped_column(Integer, nullable=False, default=50000)
    # Judge sensitivity (Phase 5) — persisted policy preferences surfaced on the
    # dashboard. Defaults to "flag" since migration 0059: this field decides
    # whether a graded breach EMAILS a human (P5 §A.2) and "block" — the old
    # default — is the loudest of the three, so nobody may be escalated into it
    # by a column default they never chose.
    enforcement_mode: Mapped[str] = mapped_column(String(16), nullable=False, server_default="flag")
    # SDK preflight enforcement (P4 §B, migration 0056) — a DIFFERENT vocabulary
    # from enforcement_mode above: observe|redact|block, applied before the model
    # is called, versus block|flag|monitor applied to a verdict after grading.
    # NULL means the workspace has expressed no opinion and the SDK ignores org
    # policy entirely, which is what every org reads until an owner chooses.
    sdk_enforcement: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # L85 (migration 0102) · "Treat every one as serious": the Inspector on the machines that run an app with this
    # workspace's key rates every finding about what goes into an AI as high. Read by the SDK through
    # GET /v1/policies; it governs no call, so it is not in the policy snapshot.
    inspector_all_serious: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False,
                                                        server_default=text("false"))
    confidence_threshold: Mapped[str] = mapped_column(String(16), nullable=False, server_default="balanced")
    notify_on_breach: Mapped[str] = mapped_column(String(16), nullable=False, server_default="immediate")
    # Optional destinations for the breach notifier (P2 · §F). NULL email falls
    # back to the org's contact_email; NULL webhook = no webhook.
    notify_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    notify_webhook_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    # ── Per-tenant AI Judge selection (migration 0053). Which judge grades THIS
    #    org's events, and whose key pays for it. Deliberately NOT part of the
    #    policy snapshot: routing/billing is operational, not evidence, and a
    #    provider key must never reach the chain. ──
    # gemini | openai | qwen | gemini+openai | gemini+qwen | openai+qwen | all
    # ⚠ AND `both`, which is what every two-judge org stored before qwen existed
    # (0071). It is NOT migrated and NOT rewritten on save: an accepted alias,
    # stored verbatim, mapped only at grading time by
    # judge_routing.normalise_provider. See that function for why the row is
    # left exactly as the customer left it.
    #
    # ⚠ String(16) IS THE CONSTRAINT ON THE VOCABULARY, not a formality.
    # "gemini+openai" is 13 characters; the three-provider value is spelled
    # "all" precisely because "gemini+openai+qwen" is 18 and would not fit. A
    # fourth provider needs a column widening, not a longer name.
    judge_provider: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="gemini")
    judge_key_mode: Mapped[str] = mapped_column(         # own (BYOK) | platform (Foxy's, premium only)
        String(16), nullable=False, server_default="own")
    # BYOK secrets — Fernet ciphertext ONLY (app/crypto_secrets.py). Never
    # returned by an API, never logged, never copied into event metadata.
    #
    # ⚠ A NEW `*_key_enc` COLUMN IS ALSO A CHANGE TO A PUBLISHED CLAIM. The DSAR
    # bundle states that every credential this workspace holds is named in
    # `withheld_fields`, so a column added here without a matching name in
    # routers/account.py EXPORT_WITHHELD_FIELDS["policy"] makes that sentence
    # false the moment the migration runs. The two are edited together.
    gemini_key_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    openai_key_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    qwen_key_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Which VERSION of the chosen provider grades this org (P6f). NULL = inherit
    # the deployment default; see migration 0058 for why there is no server
    # default and no CHECK constraint. Unlike the two columns above, a model id
    # is not a secret — it is recorded on the verdict so the ledger can say which
    # model produced each grade.
    gemini_judge_model: Mapped[str | None] = mapped_column(String(64), nullable=True)
    openai_judge_model: Mapped[str | None] = mapped_column(String(64), nullable=True)
    qwen_judge_model: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class User(Base):
    """A human dashboard account (email/password + role), scoped to one org.

    Separate from the org API key: the SDK authenticates with the machine Bearer
    key (require_org); humans log in here over a signed cookie session.
    """
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("org_id", "email", name="uq_user_org_email"),)

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(320), nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String, nullable=False)   # bcrypt
    role: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="member")             # admin | member
    # L66 · the Company profile's edit right, granted to a member by an admin (`auth.may_edit_profile`). An admin
    # holds the right whatever this says; a demotion clears it (`auth_human.change_role`). Migration 0101.
    profile_editor: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    # Offboarding: a disabled user cannot log in and any live session is rejected
    # (see auth.require_org's human path / auth_human.login).
    disabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false")
    # Google SSO link (nullable, globally unique): set on first Google sign-in so
    # the identity resolves unambiguously thereafter. Google users have an unusable
    # placeholder password_hash (they authenticate via Google, not a password).
    google_sub: Mapped[str | None] = mapped_column(String(255), nullable=True, unique=True)
    # Email-OTP MFA (opt-in, Phase 5 · 5B.5) — dashboard login, mirrors staff.
    mfa_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false")
    mfa_code_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mfa_code_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    # #448 · wrong codes against the pending LOGIN code; the fifth burns it (`mfa.check_code`), and issuing a new
    # login code resets it. Only the login code lives in `mfa_code_*` (#458): every other purpose has its own row.
    mfa_failed_codes: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default="0", default=0)
    # #467 · the hash (`mfa.hash_code`, keyed since #589) of the login challenge the password step returned with the
    # pending code, once. The code step needs both, so a code alone (a shared mailbox, a leaked hash) signs no one
    # in. Spent with the code; replaced by the next code. Never serialised.
    mfa_challenge_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # #421 · the last sign-in that PROVED the person: a password (after its code under MFA), Google, company SSO,
    # or a handoff that passed the code. The desktop handoff asks for the emailed code when this is older than
    # `auth_human.HANDOFF_REVERIFY_AFTER`, or NULL ("never"). Written only by `_establish_session(proved=True)`.
    last_verified_login_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    # Password-reset link token (Phase 5 · 5D) — SHA-256 hash only, single-use, 1h TTL.
    reset_token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reset_token_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True, server_default=func.now())  # #591 · the database allows NULL here (its migration's DDL); now() fills every row
    # Dashboard onboarding checklist state (P4) — a small JSONB bag, e.g. {"dismissed": true}. The
    # checklist COMPLETION is computed live from real data; only dismissal is persisted here.
    onboarding_state: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    # Identity + prefs (P14). full_name → avatar initial + greeting once set (else the email localpart).
    # preferences: small JSONB bag (hide_sensitive_metadata + notification prefs).
    full_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    preferences: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    # Avatar (P6c). The PATH only — the bytes live on a mounted volume, so reading
    # a user row never drags an image along with it, and the column stays small
    # enough to be in every SELECT the app already does.
    # avatar_updated_at is what the dashboard hangs its ?v= cache-buster on: a
    # fresh upload replaces the old picture at once instead of whenever the
    # browser happens to expire it.
    avatar_path: Mapped[str | None] = mapped_column(String(255), nullable=True)
    avatar_updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)


class ApiKey(Base):
    """A named SDK API key, one org can hold many (Phase 3 A2).

    The plaintext key is shown once at creation and never stored — only
    ``key_hash`` = HMAC-SHA256(server pepper, key) is kept, so a DB leak alone
    can't recover a usable key (unlike the legacy plain-SHA256 org key, which
    require_org still honours as a fallback). No RLS: require_org looks a key up
    *before* the tenant GUC is set, so isolation here is enforced in app code
    (every management query filters on org_id).
    """
    __tablename__ = "api_keys"
    __table_args__ = (
        UniqueConstraint("key_hash", name="uq_api_keys_key_hash"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(64), nullable=False)   # display only e.g. foxy_sk_1a2…7e02
    key_hash: Mapped[str] = mapped_column(
        String(64), index=True, nullable=False)             # HMAC-SHA256 hex
    # #417 · WHICH pepper `key_hash` was made under: `auth.pepper_id(pepper)`,
    # never the pepper. NULL = hashed before 0082; the key's next authentication
    # stamps it. Withheld wherever key_hash is (the export, the staff data
    # browser): server plumbing that never leaves.
    pepper_id: Mapped[str | None] = mapped_column(String(16), nullable=True)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="active")             # active | revoked
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True, server_default=func.now())  # #591 · the database allows NULL here (its migration's DDL); now() fills every row
    last_used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(          # NULL = never expires
        DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)


class ChainAnchor(Base):
    """A public-chain anchor of an org's hash-chain head (Phase 3 A1).

    Each row records that the org's chain head (``root_hash`` = the latest
    audit_logs.chain_hash at ``last_seq``) was published to a public chain in
    transaction ``tx_hash``. Once confirmed, anyone holding this receipt can
    check the on-chain value and prove the ledger existed in that state at that
    block — so tampering is detectable EXTERNALLY, not just by our own recompute.
    RLS-scoped by org_id like audit_logs; also filtered in app code.
    """
    __tablename__ = "chain_anchors"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False, index=True)
    root_hash: Mapped[str] = mapped_column(String(64), nullable=False)   # chain head at anchor time
    last_seq: Mapped[int] = mapped_column(BigInteger, nullable=False)    # seq of the head row
    chain: Mapped[str] = mapped_column(String(32), nullable=False)       # sepolia | stub
    tx_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    block_number: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="pending")           # pending|confirmed|failed
    detail: Mapped[str | None] = mapped_column(String(500), nullable=True)
    anchored_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True, server_default=func.now())  # #591 · the database allows NULL here (its migration's DDL); now() fills every row
    confirmed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)


# ─────────────────────── Platform / admin ("site 3") tables ───────────────────
# These power the internal admin site. Staff read cross-org with app.current_org
# UNSET, so tables read ONLY on a staff path (or with a NULLABLE org_id) are
# deliberately WITHOUT RLS — a nullable org_id can never match the RLS predicate,
# so RLS there would hide the very rows staff need. Tables a CUSTOMER also reads
# (invoices, usage_daily) keep org-scoped RLS exactly like audit_logs.


class StaffUser(Base):
    """A foxy.audit *platform* employee — NOT tenant-scoped (no org_id, no RLS).

    Staff log in over a SEPARATE session cookie (foxy_staff_session) and are
    resolved by auth.require_staff, which never sets app.current_org — so a staff
    query reads across ALL orgs (the docker 'foxy' superuser bypasses FORCE RLS).
    A customer `users` row can never satisfy require_staff and vice-versa: the two
    channels use disjoint session keys, cookie names, and signing secrets.
    """
    __tablename__ = "staff_users"
    __table_args__ = (
        CheckConstraint("platform_role IN ('viewer', 'operator', 'superadmin')", name="ck_staff_platform_role"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String, nullable=False)   # bcrypt
    platform_role: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="viewer")            # viewer|operator|superadmin
    disabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false")
    # Profile + preferences (Phase B · dashboard parity). preferences is a small
    # JSONB bag of booleans (hide_sensitive_metadata + notify_*), NULL = defaults.
    full_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    preferences: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    # Last successful sign-in (Phase E) — stamped by _establish_staff_session.
    last_login_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    # Email-OTP MFA (opt-in, Phase 5 · 5B.5)
    mfa_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false")
    mfa_code_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mfa_code_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    # #448 · wrong codes against the pending staff LOGIN code; the fifth burns it. Step-up and MFA enrolment codes
    # live in `staff_verification_codes` since #458, so a session can no longer reach this slot.
    mfa_failed_codes: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default="0", default=0)
    # #467 · the staff login challenge's hash (`mfa.hash_code`), as on `users`: the code step needs it with the code.
    mfa_challenge_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Password-reset link token (Phase 5 · 5D) — SHA-256 hash only, single-use, 1h TTL.
    reset_token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reset_token_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("staff_users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True, server_default=func.now())  # #591 · the database allows NULL here (its migration's DDL); now() fills every row


class AdminAction(Base):
    """Append-only audit trail of every state-changing staff action.

    Written in the SAME transaction as the mutation it records, so a committed
    suspend without a logged action cannot happen. The reverse is NOT
    guaranteed and one site trades it deliberately — see app/admin_audit.py's
    module docstring for which, and why over-reporting an attempt beats
    silently missing a real sign-in. No RLS (platform-only); staff must never
    be able to DELETE from it.

    G5 · #79 — hash-chained. Rows written from migration 0066 onward carry seq /
    prev_hash / chain_hash, so an edited field or a removed middle row breaks a
    recompute at a nameable seq. Rows written BEFORE it carry NULL in all three
    and are reported as predating the chain; giving them hashes would produce
    something shaped like evidence that proves only that a migration ran.
    app/admin_chain.py is the single implementation, writer and verifier.
    """
    __tablename__ = "admin_actions"
    __table_args__ = (
        Index("ix_admin_actions_staff", "staff_user_id"),
        Index("ix_admin_actions_org", "target_org_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    staff_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("staff_users.id"), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    # NOT A FOREIGN KEY since 0078 (#23): a purged workspace leaves this row
    # behind, pointing at an organizations row that no longer exists. The value
    # is an input of compute_admin_chain_hash, so it can never be nulled or
    # rewritten: the staff trail outlives its subject and still verifies.
    target_org_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), nullable=True)
    target_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    target_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    detail: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # ⚠ SET EXPLICITLY BY record_admin_action, not left to the server default.
    # server_default=func.now() fills at INSERT, which is after the writer has to
    # hash the row — so a column the writer cannot see is a column an editor can
    # change without breaking anything, and on an audit trail WHEN is most of the
    # point. The default stays for any row written outside the helper.
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True, server_default=func.now())  # #591 · the database allows NULL here (its migration's DDL); now() fills every row
    # NULL on every row that predates migration 0066 — see the class docstring.
    seq: Mapped[int | None] = mapped_column(BigInteger, unique=True, nullable=True)
    prev_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    chain_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)


class AdminChainAnchor(Base):
    """A public-chain anchor of the STAFF audit chain's head (A1 · #143, #144).

    ``admin_actions`` is hash-chained, which catches an edited field or a removed
    middle row. It cannot catch entries removed from the END — seq 1..N-k
    recomputes perfectly — nor a wholesale delete, which restarts at seq 1. Both
    need an outside witness. Each row here records that the chain head
    (``root_hash`` at ``last_seq``) was published to a public chain, so a third
    party holding the receipt can prove the trail existed in that state.

    NOT chain_anchors: that table's org_id is NOT NULL and RLS-scoped, and this
    chain is platform-wide. See migration 0067 for why that mattered.

    ⚠ ``covers_from_seq``/``unchained_before`` are on the receipt on purpose. The
    rows predating migration 0066 carry no hash and cannot be witnessed, so a
    receipt states the range it covers rather than implying the whole table.

    What this earns is the project's own phrase — "tamper-evident, independently
    verifiable" — and nothing stronger. anchor.py:16 states why.
    """
    __tablename__ = "admin_chain_anchors"
    __table_args__ = (
        Index("ix_admin_chain_anchors_anchored_at", text("anchored_at DESC")),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    root_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    last_seq: Mapped[int] = mapped_column(BigInteger, nullable=False)
    covers_from_seq: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="1")
    unchained_before: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="0")
    chain: Mapped[str] = mapped_column(String(32), nullable=False)
    tx_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    block_number: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default="pending")
    detail: Mapped[str | None] = mapped_column(String(500), nullable=True)
    anchored_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())
    confirmed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)


class StaffNotification(Base):
    """A notification for a platform-staff member, generated from a REAL event (a broadcast, a
    staff action targeting them, or a system/org event) — never fabricated. Platform-only (no RLS
    policy). One row per recipient (broadcasts fan out) so read state is per-staff. (Phase D)

    #406 · the staff twin of `notifications`' third partial index (0081): the admin console's
    per-day count of the new-device security e-mails that did not go reads BOTH tables, and this
    one had no partial at all.
    """
    __tablename__ = "staff_notifications"
    __table_args__ = (
        Index("ix_staff_notifications_email_undelivered", "kind", "created_at",
              postgresql_where=text(
                  "target_type IN ('email_failed', 'email_undeliverable')")),
        Index("ix_staff_notifications_recipient", "staff_user_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # nullable = a broadcast-to-all row (unused while broadcasts fan out per-staff; kept for flex)
    staff_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("staff_users.id"), nullable=True)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    body: Mapped[str | None] = mapped_column(Text, nullable=True)
    level: Mapped[str] = mapped_column(String(16), nullable=False, server_default="info")
    target_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    target_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())


class StaffSession(Base):
    """A device session for a platform-staff member (Phase E). The signed staff cookie carries an
    opaque token whose SHA-256 is stored here; require_staff validates it (not revoked, <=2h) and
    refreshes last_seen_at — enabling an active-devices list + revoke + log-out-everywhere. NO
    remember-me: the 2h cookie max-age is kept. Platform-only (no RLS policy). token_hash never leaves
    the server.
    """
    __tablename__ = "staff_sessions"
    __table_args__ = (
        Index("ix_staff_sessions_owner", "staff_user_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    staff_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("staff_users.id"), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(400), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)


class UserSession(Base):
    """A customer device session (dashboard P3). The signed customer cookie carries an opaque token
    whose SHA-256 is stored here; require_user validates it (not revoked, not past expires_at) and
    refreshes last_seen_at — enabling an active-devices list + revoke + log-out-everywhere. remember_me
    on login picks expires_at (30d) vs the 12h default. Per-org (org_isolation RLS). token_hash never
    leaves the server.
    """
    __tablename__ = "user_sessions"
    __table_args__ = (
        Index("ix_user_sessions_owner", "user_id"),
        Index("ix_user_sessions_org", "org_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(400), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)


class Notification(Base):
    """A customer notification (dashboard P16), generated idempotently from REAL events (policy
    breaches, quota crossings). Per-org; user_id NULL = org-wide. read_at is per-row. org_isolation RLS.

    #396 · the org-wide `workspace_deleted` marker (`target_type` email_pending → email_sent) is
    what the worker's 5-second sweep probes; the partial index (0079) keeps that probe an index
    touch of the near-empty pending set rather than a scan of every tenant's rows.

    #398 · the per-user `new_device` marker (`target_type` email_pending → email_sent / email_failed /
    email_undeliverable (#405 — terminal: no mailbox to send to),
    `target_id` the session) is the same sweep's other probe; its sibling index (0080) is partial on
    `user_id IS NOT NULL`, where 0079's is on `IS NULL`, so each probe touches only its own set.

    #406 · the third partial (0081) serves the other direction — the admin console's POLLED per-day
    count of the markers that did NOT go. It is not predicated on `user_id`, because that count does
    not filter on it and a partial index serves only a query that implies its predicate."""
    __tablename__ = "notifications"
    __table_args__ = (
        Index("ix_notifications_email_pending", "kind", "created_at",
              postgresql_where=text("target_type = 'email_pending' AND user_id IS NULL")),
        Index("ix_notifications_email_pending_user", "kind", "created_at",
              postgresql_where=text("target_type = 'email_pending' AND user_id IS NOT NULL")),
        Index("ix_notifications_email_undelivered", "kind", "created_at",
              postgresql_where=text(
                  "target_type IN ('email_failed', 'email_undeliverable')")),
        Index("ix_notifications_org", "org_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False)
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    body: Mapped[str | None] = mapped_column(Text, nullable=True)
    level: Mapped[str] = mapped_column(String(16), nullable=False, default="info")
    target_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    target_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())
    # Cutover-security rework 2 SR8 (0090) · the delivery state of an outbox marker that is retried, today the
    # `handoff_refused` tripwire only (`user_notifications.send_handoff_refused_alerts`): sends tried, when the next
    # may run, and when the last was claimed (on a sent marker, when it went). Every other kind leaves them as they
    # are inserted: 0 and NULL.
    send_tries: Mapped[int] = mapped_column(SmallInteger, nullable=False, server_default="0", default=0)
    next_send_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class VerificationCode(Base):
    """A generic emailed-code for customer step-up re-auth (dashboard P15). Dedicated table so step-up
    never collides with login MFA (users.mfa_code_*). Confirming a code mints a short-lived session
    grant. Per-org (org_isolation RLS). code_hash never leaves the server.

    #458 · every purpose a session can reach has its row here, never the login slot: `step_up`, `key_regen`
    (`/v1/keys/regenerate/*`) and `mfa_enable` (`/v1/auth/mfa/enroll` then `/enable`). One live row per user and
    purpose: issuing a code spends the older ones (`mfa.issue_row_code`). `failed_codes` counts wrong guesses
    against the row's code; the fifth burns it (`mfa.check_code`), and the row answers "burned" until a new code
    is issued."""
    __tablename__ = "verification_codes"
    __table_args__ = (
        Index("ix_verification_codes_user", "user_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False)
    purpose: Mapped[str] = mapped_column(String(32), nullable=False)
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    # #458 · wrong codes against this row's code; the fifth burns it.
    failed_codes: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default="0", default=0)


class StaffVerificationCode(Base):
    """#458 · a staff member's emailed code for anything but the login: `step_up` and `mfa_enable`.

    Until #458 these lived in `staff_users.mfa_code_*`, the login slot, so a session asking for a step-up code
    replaced a login code the person had just been emailed, and a cap on that slot would let five wrong guesses
    from a stolen session burn it. Like `staff_users`, it has no org and no RLS: staff paths run as the superuser
    and read across orgs. Shaped like `verification_codes`, one live row per staff member and purpose.
    `code_hash` never leaves the server."""
    __tablename__ = "staff_verification_codes"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    staff_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("staff_users.id", ondelete="CASCADE"), nullable=False, index=True)
    purpose: Mapped[str] = mapped_column(String(32), nullable=False)
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    failed_codes: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default="0", default=0)


class ExportJob(Base):
    """History/audit of a compliance export (dashboard P11) — logs CSV/JSON or the passport. The
    server keeps NO file archive; a re-download re-runs the producer, so file_ref is reserved. Per-org
    (org_isolation RLS)."""
    __tablename__ = "export_jobs"
    __table_args__ = (
        Index("ix_export_jobs_org", "org_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False)
    requested_by: Mapped[str | None] = mapped_column(String(320), nullable=True)
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    params: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="completed")
    file_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)


class TrafficEvent(Base):
    """One request across any of the 3 sites — the traffic feed for the admin
    site. Written OFF the request hot path by
    middleware/traffic.py. Platform-only, NO RLS: org_id is nullable (anonymous
    marketing traffic has none), which structurally rules RLS out, and it is read
    only by staff. Range-partitioned by created_at (see migration 0012), so the
    effective PK is (id, created_at). Privacy: ip/ua are HMAC-hashed, never raw;
    path/referrer carry NO query string; no bodies/headers/secrets are stored.
    """
    __tablename__ = "traffic_events"
    __table_args__ = (
        Index("ix_traffic_org_created", "org_id", text("created_at DESC"), postgresql_where=text("org_id IS NOT NULL")),
        Index("ix_traffic_site_created", "site", text("created_at DESC")),
        Index("ix_traffic_status_created", "status_code", text("created_at DESC"), postgresql_where=text("status_code >= 400")),
        Index("ix_traffic_visitor", "visitor_id", "created_at", postgresql_where=text("visitor_id IS NOT NULL")),
        CheckConstraint("site IN ('marketing', 'app', 'admin')", name="ck_traffic_site"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    site: Mapped[str] = mapped_column(String(16), nullable=False)        # marketing|app|admin
    path: Mapped[str] = mapped_column(String(512), nullable=False)       # route only, no query string
    method: Mapped[str] = mapped_column(String(8), nullable=False)
    status_code: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    org_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    staff_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("staff_users.id"), nullable=True)
    ip_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)   # HMAC(pepper, ip)
    ua_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)   # HMAC(pepper, user-agent)
    referrer: Mapped[str | None] = mapped_column(String(512), nullable=True)
    visitor_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    session_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), primary_key=True, server_default=func.now())   # partition key


class ConsentEvent(Base):
    """One cookie-consent decision from the marketing banner — an auditable trail
    for GDPR/CCPA. IP/UA are HMAC-hashed (never raw), like traffic_events. Platform-
    only, no RLS (anonymous marketing visitors, read by staff)."""
    __tablename__ = "consent_events"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True)
    region: Mapped[str | None] = mapped_column(String(8), nullable=True)      # eu|us|other
    regime: Mapped[str | None] = mapped_column(String(8), nullable=True)      # gdpr|ccpa
    analytics: Mapped[bool] = mapped_column(Boolean, nullable=False)
    functional: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    policy_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    ip_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ua_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)


class MarketingLead(Base):
    """A marketing-site conversion before it becomes a paying org. Platform-only,
    NO RLS (no org_id until conversion; pre-sales data never on a customer path)."""
    __tablename__ = "marketing_leads"
    __table_args__ = (
        Index("ix_leads_converted_org", "converted_org_id", postgresql_where=text("converted_org_id IS NOT NULL")),
        Index("ix_leads_status_created", "status", "created_at"),
        # `routers/leads._LIVE_LEAD_INDEX` names it: one live lead per address, whatever its case (#570),
        Index("uq_leads_email_active", text("lower(email)"), unique=True, postgresql_where=text("status <> 'churned'")),
        CheckConstraint("status IN ('new', 'trial', 'converted', 'churned')", name="ck_lead_status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    company: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    subject: Mapped[str | None] = mapped_column(String(128), nullable=True)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    utm_campaign: Mapped[str | None] = mapped_column(String(128), nullable=True)
    utm_source: Mapped[str | None] = mapped_column(String(128), nullable=True)
    utm_medium: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="new")               # new|trial|converted|churned
    # NOT A FOREIGN KEY since 0078 (#23): the workspace this lead became may
    # have been purged; admin_leads then reports `converted_org_purged`.
    converted_org_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), nullable=True)
    detail: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True, server_default=func.now())  # #591 · the database allows NULL here (its migration's DDL); now() fills every row
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True, server_default=func.now(), onupdate=func.now())  # #591 · the database allows NULL here (its migration's DDL); now() fills every row
    # Admin support inbox: read/claim/reply tracking (migration 0033)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    claimed_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("staff_users.id"), nullable=True)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reply: Mapped[str | None] = mapped_column(Text, nullable=True)
    replied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class StripeEvent(Base):
    """Durable, idempotent log of every verified Stripe webhook event. Makes the
    formerly fire-and-forget webhook auditable + replay-safe (UNIQUE stripe_event_id
    → ON CONFLICT DO NOTHING). Platform-only, NO RLS (org_id may be null / precede
    an org; billing audit is staff-only)."""
    __tablename__ = "stripe_events"
    __table_args__ = (
        Index("ix_stripe_events_event_id", "stripe_event_id", unique=True),
        Index("ix_stripe_events_org", "org_id", text("received_at DESC"), postgresql_where=text("org_id IS NOT NULL")),
        Index("ix_stripe_events_type_received", "type", "received_at"),
        CheckConstraint("status IN ('received', 'processed', 'ignored', 'failed')", name="ck_stripe_event_status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    stripe_event_id: Mapped[str] = mapped_column(
        String(255), nullable=False)           # evt_… idempotency key (`ix_stripe_events_event_id`)
    type: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    # NOT A FOREIGN KEY since 0078 (#23): a processor event is kept as a financial
    # record after its workspace is purged (record-of-processing B4).
    org_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), nullable=True)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="received")          # received|processed|ignored|failed
    error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True, server_default=func.now())  # #591 · the database allows NULL here (its migration's DDL); now() fills every row
    processed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)


class PaymentEvent(Base):
    """Durable, idempotent log of every verified webhook from a NON-Stripe
    processor. Same shape and same guarantees as ``stripe_events``, deliberately
    a separate table: a table named for one processor holding another's events is
    a lie that costs an hour of confusion later, and the migration is cheap.

    ``provider_event_id`` is Paddle's ``event_id`` (``evt_…``) and NOT its
    ``notification_id`` (``ntf_…``). The distinction is the whole idempotency
    story: Paddle guarantees at-least-once delivery and retries on exponential
    backoff, and ``notification_id`` is unique **per delivery attempt** while
    ``event_id`` is unique **per event**. Keying on the wrong one would store a
    fresh row for every retry and re-run every side effect.

    Platform-only, NO RLS — the same posture as ``stripe_events`` and for the
    same structural reason: ``org_id`` is nullable (an event can arrive before we
    can resolve an org, or for none at all), and a NULL can never match an RLS
    policy predicate, so RLS would hide exactly the rows staff need to debug a
    failed payment.
    """
    __tablename__ = "payment_events"
    __table_args__ = (
        UniqueConstraint("provider_event_id", name="uq_payment_events_provider_event_id"),
        Index("ix_payment_events_org", "org_id", text("received_at DESC")),
        Index("ix_payment_events_provider_received", "provider", "received_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)      # "paddle"
    provider_event_id: Mapped[str] = mapped_column(
        String(255), index=True, nullable=False)              # evt_… idempotency key
    type: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    # NOT A FOREIGN KEY since 0078 (#23): a processor event is kept as a financial
    # record after its workspace is purged (record-of-processing B4).
    org_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), nullable=True)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="received")             # received|processed|ignored|failed
    error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())
    processed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)


class Invoice(Base):
    """Billing history for an org. RLS-scoped by org_id like audit_logs — a
    customer reads its OWN invoices; staff (superuser, GUC unset) read all."""
    __tablename__ = "invoices"
    # What makes both M3f writers idempotent: a replayed Paddle webhook and a
    # staff member pressing Apply twice land on the row already there. Declared
    # here as well as in migration 0063 so the model and the schema agree —
    # otherwise an autogenerate would propose dropping it.
    __table_args__ = (
        UniqueConstraint("provider", "provider_ref", name="uq_invoices_provider_ref"),
        Index("ix_invoices_org_created", "org_id", "created_at"),
        Index("ix_invoices_stripe_id", "stripe_invoice_id", unique=True),
        # L57 · D1 (0098) · `refunded`: a Paddle receipt refunded in full, which no `paid` total counts
        CheckConstraint("status IN ('draft', 'open', 'paid', 'refunded', 'void', 'uncollectible')",
                        name="ck_invoice_status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # NOT A FOREIGN KEY since 0078 (#23): invoices are kept as financial records
    # after their workspace is purged (record-of-processing B4).
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), nullable=False)
    # ── M3f · the processor that took the money ────────────────────────────
    # `stripe_invoice_id` keeps meaning EXACTLY what its name says: the id of a
    # Stripe invoice. It is nullable now because rows from other processors do
    # not have one — NOT so that a Paddle id or a Payoneer reference can be
    # written into it. Overloading a column named for one processor is a lie
    # about the table that the next reader has to un-learn.
    provider: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default="stripe")   # stripe|paddle|manual
    #: The processor's own id (`txn_…`), or the reference a staff member typed
    #: when a customer paid outside any processor. NULL for a legacy Stripe row.
    provider_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    stripe_invoice_id: Mapped[str | None] = mapped_column(
        String(255), nullable=True)   # #591 · unique by `ix_invoices_stripe_id`
    #: NULLABLE since M3f. A staff member activating a plan records WHICH payment
    #: they saw, not how much it was — there is no amount field on that form. A
    #: zero would say the customer paid nothing, which is the fake data this
    #: project forbids, so an unrecorded amount is NULL and renders as a dash.
    amount_cents: Mapped[int | None] = mapped_column(Integer, nullable=True)
    currency: Mapped[str] = mapped_column(String(3), nullable=False, server_default="usd")
    status: Mapped[str] = mapped_column(String(16), nullable=False)      # draft|open|paid|refunded|void|uncollectible
    period_start: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    period_end: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True, server_default=func.now())  # #591 · the database allows NULL here (its migration's DDL); now() fills every row


class UsageDaily(Base):
    """Per-org, per-day rollup of audit_logs so admin dashboards never scan the
    raw ledger. Populated incrementally by the worker (app/usage.py). RLS-scoped
    by org_id like audit_logs (a customer reads its own quota widget; staff read
    all) — keeping the aggregate no broader than its RLS-protected source."""
    __tablename__ = "usage_daily"
    __table_args__ = (
        UniqueConstraint("org_id", "day", name="uq_usage_org_day"),
        Index("ix_usage_daily_org", "org_id"),
        Index("ix_usage_daily_day", "day"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False)
    day: Mapped[datetime] = mapped_column(Date, nullable=False)
    logs_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    tokens_sum: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="0")
    breach_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    graded_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    failed_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    pending_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    computed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True, server_default=func.now())  # #591 · the database allows NULL here (its migration's DDL); now() fills every row


class WorkerHeartbeat(Base):
    """Read-only mapping of the single-row liveness table created by migration
    0007 (previously managed via raw SQL only in worker.py/health.py). Added
    for the admin data browser's benefit — never written through the ORM;
    the worker keeps updating it directly."""
    __tablename__ = "worker_heartbeat"

    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True)
    beat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # #472 item 3 (0089) · why grading is paused, written by `worker._grading_role_ready` and cleared by the next
    # heartbeat. NULL while the worker grades.
    paused_reason: Mapped[str | None] = mapped_column(Text, nullable=True)


class LoginEvent(Base):
    """Login-attempt history (Phase 5 · 5K) — successes AND failures, for security
    visibility. Platform/audit table, NO RLS (org_id is nullable for a failed
    login on an unknown email, which structurally rules RLS out); the history
    endpoint filters by org_id in app code.

    #439 (0084) · a sign-in stores `ip_hash` / `ua_hash` (`auth.hash_key`),
    `ip_class` (the /24 or /48) and `ua_family` ("Chrome on Windows"). #443 · 0094
    dropped the plain `ip` and `user_agent`, once every deployment had converted
    the rows written before 0084."""
    __tablename__ = "login_events"
    __table_args__ = (
        # #485 4b · `handoff_refusals.record`'s fold: one refused row per workspace, address and day. Built
        # concurrently by 0094 (#407): every sign-in inserts here.
        Index("ix_login_events_refused_fold", "org_id", "ip_hash", text("created_at DESC"),
              postgresql_where=text("success IS FALSE AND last_attempt_at IS NOT NULL")),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=True, index=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    ip_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ua_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ip_class: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ua_family: Mapped[str | None] = mapped_column(String(64), nullable=True)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True, server_default=func.now(), index=True)  # #591 · the database allows NULL here (its migration's DDL); now() fills every row
    # S1 (cutover-security, 0090) · how many tries this row stands for: 1, except the rows an old desktop app's
    # refused org-key sign-ins fold into, one per address a day (`handoff_refusals`), which count them rather than
    # repeating them.
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default="1", default=1)
    # Rework 1 SR2, rework 2 SR12 · the latest of those tries, set on a refused-handoff row from its first try (so it
    # also marks the rows a refusal writes); NULL on every row other paths write, whose `created_at` is their one try.
    # Every reader that orders or windows sign-ins by recency reads `login_history.latest()`.
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class KnownDevice(Base):
    """#361 · the new-device fingerprint with its own lifetime (migration 0077).

    One row per (owner, device). `fingerprint` is sha256(pepper ‖ ua_family ‖
    ip_class) — no raw IP, no raw user-agent, ever (login_history.device_fingerprint).
    A customer row carries user_id + org_id; a staff row carries staff_user_id
    with org_id NULL; the check constraint forbids any other shape. Posture A
    (org_isolation): the staff rows are reachable only by BYPASSRLS roles, which
    is every reader they have. Retention keys off `last_seen`, 12 months
    (`config.known_devices_retention_days`, `usage.purge_known_devices`)."""
    __tablename__ = "known_devices"
    # #525 · everything 0077 built, declared: the upsert's two partial unique indexes
    # (`login_history._upsert` conflicts on them), the three lookups and the one-owner rule.
    __table_args__ = (
        CheckConstraint(
            "(user_id IS NOT NULL AND org_id IS NOT NULL AND staff_user_id IS NULL) OR "
            "(user_id IS NULL AND org_id IS NULL AND staff_user_id IS NOT NULL)",
            name="ck_known_devices_one_owner"),
        Index("ix_known_devices_user", "user_id", "last_seen"),
        Index("ix_known_devices_staff", "staff_user_id", "last_seen"),
        Index("ix_known_devices_last_seen", "last_seen"),
        Index("uq_known_devices_user_fp", "user_id", "fingerprint", unique=True,
              postgresql_where=text("user_id IS NOT NULL")),
        Index("uq_known_devices_staff_fp", "staff_user_id", "fingerprint", unique=True,
              postgresql_where=text("staff_user_id IS NOT NULL")),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=True)
    staff_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("staff_users.id", ondelete="CASCADE"), nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now())


class AuthHandoffToken(Base):
    """Single-use, short-TTL token for the desktop pet -> dashboard auto-login handoff.
    The pet (holding the org API key) mints one via POST /v1/auth/handoff; the dashboard
    redeems ?handoff=<token> to establish a session. Only the SHA-256 hash is stored. No
    RLS — it's auth plumbing, resolved by a hash lookup and gated on unused + unexpired."""
    __tablename__ = "auth_handoff_tokens"
    __table_args__ = (
        # #421 rework 2 · `_last_handoff_code`: an admin's newest code, by user and expiry. #449 purges a token a
        # day past its expiry, so the table no longer only grows. Partial: a token that never had a code (a
        # one-step handoff) is not in it. 0085 builds it concurrently (#407).
        Index("ix_auth_handoff_tokens_user_code", "user_id", "code_expires_at",
              postgresql_where=text("code_expires_at IS NOT NULL")),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # #421 rework · the handoff's OWN code. Its hash and expiry live here, never in the admin's `mfa_code_*`, so a
    # key-holder can neither burn nor use the admin's login code, and `/v1/auth/mfa` never sees this one. A used
    # code is cleared whole; a burned one keeps its expiry, which is the admin's once-a-minute record.
    code_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    code_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # #421 · wrong codes against this token's code; the fifth burns the token and its code.
    failed_codes: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default="0", default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=True, server_default=func.now())  # #591 · the database allows NULL here (its migration's DDL); now() fills every row


class HandoffRefusal(Base):
    """S1 (cutover-security, 0090) · one row per workspace: its refused old-app handoffs (D5), as amended by the
    owner on 2026-10-07. A desktop app older than 1.18.0 cannot take the emailed code, so its org-key sign-in is
    refused with nothing minted; the refusal is the only trace a stolen SDK key leaves, so it keeps a tripwire:

    * one email a day to the workspace's admins, staged when `window_started_at` opens a new 24-hour window (none
      while user notifications are switched off, rework 2 SR10);
    * one sign-in history row per address per day in `login_events`, whose `attempts` the day's later tries from
      that address add to (rework 2 SR11);
    * the dashboard notice: `unseen` tries since an admin last dismissed it, the latest at `last_at`.

    Posture A (org_isolation): the refusal scopes the workspace first and writes it as `foxy_app` (rework 1 SR5),
    and the notice reads and dismisses it as `foxy_app` under the admin's own workspace (`handoff_refusals.py`)."""
    __tablename__ = "handoff_refusals"

    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True)
    window_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    unseen: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0", default=0)
    last_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    dismissed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class TermsAcceptance(Base):
    """#549 (0092) · a workspace's acceptance of the Terms of Service and the Privacy Policy, one row per pair of versions.

    Written by `POST /v1/terms/accept` (`routers/terms.py`), which the welcome page calls when its terms box is ticked,
    with the API key signup just issued: the key names the workspace, so nothing the browser says chooses it. L43
    (#584): and by a Google sign-up (`routers/auth_google.py`), source `google`, when it creates the workspace. The
    versions are the documents this deployment serves and the time is the database's. It holds nothing about the
    person or the device (no user, no IP address, no user agent): the key proves the workspace, not who ticked.
    Posture A (org_isolation). Exported with the account (`terms_acceptances`), erased with the workspace. One row
    per workspace per pair of versions: the first acceptance of a pair is the evidence."""
    __tablename__ = "terms_acceptances"
    __table_args__ = (
        UniqueConstraint("org_id", "terms_version", "privacy_version", name="uq_terms_acceptance_versions"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    terms_version: Mapped[str] = mapped_column(String(16), nullable=False)
    privacy_version: Mapped[str] = mapped_column(String(16), nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    accepted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now())


class PlatformConfig(Base):
    """Platform-global config overrides (P3 · §F) — feature flags, default quotas,
    alert thresholds. Effective value = this override OR the Settings default. No
    org_id → platform-only (FORCE RLS with no policy; superuser staff bypass)."""
    __tablename__ = "platform_config"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict | None] = mapped_column(JSONB, nullable=True)   # scalar stored as JSON
    updated_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("staff_users.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class PlatformAnnouncement(Base):
    """Broadcast banner shown on the ops console (P3 · §G). Platform-only."""
    __tablename__ = "platform_announcements"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    level: Mapped[str] = mapped_column(String(16), nullable=False, server_default="info")
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    starts_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ends_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("staff_users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())


# ───────────────────────── Live proof (L54, migration 0096) ─────────────────────────


class ChainCheckpoint(Base):
    """L54 (0096) · the proof job's record that it recomputed a workspace's chain up to `seq` and found `chain_hash`.

    A lineage is one recompute from genesis (`method` `genesis`, `from_seq` 0) and the checkpoints later passes made
    from it (`method` `checkpoint`), all carrying its `lineage_id` and its time, `genesis_at`. `GET /v1/verify` above
    `VERIFY_LIMIT` rows recomputes from the newest checkpoint of the newest lineage no more than 8 days old that is not
    retired (`app.checkpoints.trusted_checkpoint`). Written only by `app.proof`. Posture A (org_isolation), cascading
    from `organizations`, not exported: each row is a ledger row's own seq and hash."""
    __tablename__ = "chain_checkpoints"
    __table_args__ = (
        CheckConstraint("method IN ('genesis', 'checkpoint')", name="ck_chain_checkpoints_method"),
        Index("ix_chain_checkpoints_org_seq", "org_id", "seq"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    lineage_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    seq: Mapped[int] = mapped_column(BigInteger, nullable=False)
    chain_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    from_seq: Mapped[int] = mapped_column(BigInteger, nullable=False)
    rows_recomputed: Mapped[int] = mapped_column(BigInteger, nullable=False)
    genesis_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    made_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ProofCheck(Base):
    """L54 (0096) · one Live proof check's result for one workspace in one pass of `app.proof`: the check, the result
    (`pass`, `fail`, `not_run`, `not_configured`), when it ran, the period it judged, its evidence (counts, seqs and
    times: never a record's content, a key or a ciphertext) and `evidence_hash` over the canonical form
    (`proof.evidence_hash`). Read by `GET /v1/proof`. Posture A (org_isolation), cascading from `organizations`,
    exported with the account (`proof_checks`), kept 400 days (`usage.purge_proof_checks`)."""
    __tablename__ = "proof_checks"
    __table_args__ = (
        CheckConstraint("result IN ('pass', 'fail', 'not_run', 'not_configured')", name="ck_proof_checks_result"),
        Index("ix_proof_checks_org_check_ran", "org_id", "check_name", "ran_at"),
        Index("ix_proof_checks_ran", "ran_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    check_name: Mapped[str] = mapped_column(String(32), nullable=False)
    result: Mapped[str] = mapped_column(String(16), nullable=False)
    ran_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    period_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    period_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    evidence: Mapped[dict] = mapped_column(JSONB, nullable=False)
    evidence_hash: Mapped[str] = mapped_column(String(64), nullable=False)


class PlatformProofCheck(Base):
    """L54 (0096) · a platform check's result (`retention`, `restore`, `isolation`), shaped like `ProofCheck` with no
    workspace. Posture C: no org_id and no row-level security, so every workspace's confined role reads it, and its
    evidence names no workspace. Not in any export (no org_id); kept 400 days (`usage.purge_proof_checks`)."""
    __tablename__ = "platform_proof_checks"
    __table_args__ = (
        CheckConstraint("result IN ('pass', 'fail', 'not_run', 'not_configured')",
                        name="ck_platform_proof_checks_result"),
        Index("ix_platform_proof_checks_check_ran", "check_name", "ran_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    check_name: Mapped[str] = mapped_column(String(32), nullable=False)
    result: Mapped[str] = mapped_column(String(16), nullable=False)
    ran_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    period_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    period_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    evidence: Mapped[dict] = mapped_column(JSONB, nullable=False)
    evidence_hash: Mapped[str] = mapped_column(String(64), nullable=False)


class JudgePayloadDaily(Base):
    """L62 (0099) · check 12's counts, per workspace and UTC day: gradings handed to an AI judge (`handed`; a row graded
    twice is two handings), those holding a field outside the allowed lists (`unlisted`) and the newest such seq, and
    enforcement rows never sent to a judge (`never_sent`). Counts only, never a field's value. Written by the worker
    (`worker._count_handing`, before the first provider call; the enforcement write-back). Posture A (org_isolation),
    cascading from `organizations`, exported with the account (`judge_payload_daily`)."""
    __tablename__ = "judge_payload_daily"

    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True)
    day: Mapped[datetime] = mapped_column(Date, primary_key=True)
    handed: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    unlisted: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    newest_unlisted_seq: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    never_sent: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class DeletionReceipt(Base):
    """L62 (0099) · the receipt of one workspace, one kind and one UTC day (`day`; rework 1: unique with `org_id` and
    `kind`, every pass of the day adding to `removed`): how many rows the purges removed, and the newest pass's period,
    cutoff (none for checkpoints outside the kept lineages, which have no age) and time. Never an id of a removed row.
    Written by `app.usage`'s purges in the delete's own transaction; read by `GET /v1/proof/deletion-receipts`; kept
    400 days (`usage.purge_proof_checks`). Posture A (org_isolation), cascading from `organizations`, exported with the
    account (`deletion_receipts`)."""
    __tablename__ = "deletion_receipts"
    __table_args__ = (
        CheckConstraint("kind IN ('login_events', 'dead_sessions', 'known_devices', 'handoff_tokens', "
                        "'proof_results', 'checkpoints', 'staff_actions', 'traffic_events', 'judge_payload_counts')",
                        name="ck_deletion_receipts_kind"),
        CheckConstraint("removed > 0", name="ck_deletion_receipts_removed"),
        UniqueConstraint("org_id", "kind", "day", name="uq_deletion_receipts_org_kind_day"),
        Index("ix_deletion_receipts_org_purged", "org_id", "purged_at"),
        Index("ix_deletion_receipts_purged", "purged_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4,
                                          server_default=text("gen_random_uuid()"))
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    day: Mapped[datetime] = mapped_column(Date, nullable=False)
    removed: Mapped[int] = mapped_column(BigInteger, nullable=False)
    period_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cutoff: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    purged_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class ProofDigest(Base):
    """L63 (0100) · one workspace's Live proof for one UTC day, sealed: each of the day's four lists (the workspace's
    results, the platform's results, the deletion receipts, the listed staff actions) as a root and a count, and the
    digest over them and the previous day's digest (`app.proof_digest`). Made at the start of a proof pass once the
    day has closed (01:00 UTC the next day); the newest one is published through the anchor provider
    (`proof_digest.publish_due`), whose receipt is kept here (`published_*`; `published_detail` never leaves the
    server). Read by `GET /v1/proof/evidence-pack` and check 16. Posture A (org_isolation), cascading from
    `organizations`, exported with the account (`proof_digests`), kept for the workspace's life: hashes and counts."""
    __tablename__ = "proof_digests"
    __table_args__ = (
        CheckConstraint("published_status IS NULL OR published_status IN ('confirmed', 'failed')",
                        name="ck_proof_digests_published_status"),
    )

    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True)
    day: Mapped[datetime] = mapped_column(Date, primary_key=True)
    prev: Mapped[str | None] = mapped_column(String(64), nullable=True)
    digest: Mapped[str] = mapped_column(String(64), nullable=False)
    results_root: Mapped[str] = mapped_column(String(64), nullable=False)
    platform_root: Mapped[str] = mapped_column(String(64), nullable=False)
    receipts_root: Mapped[str] = mapped_column(String(64), nullable=False)
    staff_root: Mapped[str] = mapped_column(String(64), nullable=False)
    results_count: Mapped[int] = mapped_column(Integer, nullable=False)
    platform_count: Mapped[int] = mapped_column(Integer, nullable=False)
    receipts_count: Mapped[int] = mapped_column(Integer, nullable=False)
    staff_count: Mapped[int] = mapped_column(Integer, nullable=False)
    made_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    published_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    published_chain: Mapped[str | None] = mapped_column(String(32), nullable=True)
    published_contract: Mapped[str | None] = mapped_column(String(64), nullable=True)
    published_tx: Mapped[str | None] = mapped_column(String(128), nullable=True)
    published_block: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    published_attempted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    published_confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    published_detail: Mapped[str | None] = mapped_column(String(500), nullable=True)


class InternshipApplication(Base):
    """Lane intern part B (0103) · one internship application from the sale site's internships page: the answers and
    the two files, each file checked by `app.file_checks` before it is stored. Platform-only, as `marketing_leads`: no
    org_id (so never in a workspace's export) and no row-level security; the confined customer role `foxy_app` has no
    right on it (0103 revokes them), so no customer path can reach it. Read only by a superadmin, in the staff console
    (`routers/admin_internships.py`); deleted 6 calendar months after `created_at` (`usage.purge_internship_
    applications`); its rows left out of the nightly dump (`deploy/backup.sh`). The database holds B2's rules too.
    foxy-extras `plans/sale-page-internships.md`, section 5 and Amendment 1."""
    __tablename__ = "internship_applications"
    __table_args__ = (
        Index("ix_internship_applications_created_at", "created_at"),
        CheckConstraint("cardinality(areas) BETWEEN 1 AND 3 AND areas <@ ARRAY['ux', 'cy', 'mk']::text[]",
                        name="ck_internship_areas"),
        CheckConstraint("CASE WHEN 'cy' = ANY (areas) THEN cyber_side IS NOT NULL AND cyber_side IN ('problem', 'solution') "
                        "ELSE cyber_side IS NULL END", name="ck_internship_cyber_side"),
        CheckConstraint("marketing_roles <@ ARRAY['Video generation', 'Video editing', 'Running campaigns', "
                        "'Keeping our pages active']::text[] AND (cardinality(marketing_roles) = 0 OR 'mk' = ANY (areas))",
                        name="ck_internship_marketing_roles"),
        CheckConstraint("hours_per_week BETWEEN 2 AND 40", name="ck_internship_hours"),
        CheckConstraint("mondays IN ('Every Monday', 'Most Mondays', 'Mondays don''t work')",
                        name="ck_internship_mondays"),
        CheckConstraint("join_from IN ('In person at GIKI', 'Online')", name="ck_internship_join_from"),
        CheckConstraint("(letter_bytes IS NULL) <> (cover_letter_text IS NULL) "
                        "AND char_length(cover_letter_text) <= 4000", name="ck_internship_letter"),
        CheckConstraint("cv_kind IN ('pdf', 'docx') AND cv_size BETWEEN 1 AND 5242880 "
                        "AND cv_size = octet_length(cv_bytes)", name="ck_internship_cv_file"),
        CheckConstraint("(letter_bytes IS NULL AND letter_name IS NULL AND letter_kind IS NULL AND letter_size IS NULL "
                        "AND letter_sha256 IS NULL) OR (letter_name IS NOT NULL AND letter_kind IN ('pdf', 'docx') "
                        "AND letter_size BETWEEN 1 AND 5242880 AND letter_size = octet_length(letter_bytes) "
                        "AND letter_sha256 IS NOT NULL)", name="ck_internship_letter_file"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    phone: Mapped[str] = mapped_column(String(24), nullable=False)
    university: Mapped[str] = mapped_column(String(160), nullable=False)
    degree_year: Mapped[str] = mapped_column(String(120), nullable=False)
    city: Mapped[str | None] = mapped_column(String(80), nullable=True)
    link: Mapped[str | None] = mapped_column(String(500), nullable=True)
    areas: Mapped[list] = mapped_column(ARRAY(Text), nullable=False)
    cyber_side: Mapped[str | None] = mapped_column(String(16), nullable=True)
    marketing_roles: Mapped[list] = mapped_column(ARRAY(Text), nullable=False, server_default=text("'{}'::text[]"))
    hours_per_week: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    mondays: Mapped[str] = mapped_column(String(24), nullable=False)
    join_from: Mapped[str] = mapped_column(String(24), nullable=False)
    cover_letter_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    cv_bytes: Mapped[bytes] = mapped_column(BYTEA, nullable=False)
    cv_name: Mapped[str] = mapped_column(String(255), nullable=False)
    cv_kind: Mapped[str] = mapped_column(String(8), nullable=False)
    cv_size: Mapped[int] = mapped_column(Integer, nullable=False)
    cv_sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    letter_bytes: Mapped[bytes | None] = mapped_column(BYTEA, nullable=True)
    letter_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    letter_kind: Mapped[str | None] = mapped_column(String(8), nullable=True)
    letter_size: Mapped[int | None] = mapped_column(Integer, nullable=True)
    letter_sha256: Mapped[str | None] = mapped_column(CHAR(64), nullable=True)
    consent_words: Mapped[str] = mapped_column(String(64), nullable=False)
