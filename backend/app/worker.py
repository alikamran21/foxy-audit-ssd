"""The durable grading worker: a Postgres-outbox poller.

Ingest (POST /v1/logs/batch) commits each chain row synchronously with
grading_status='pending' (the column default). That commit IS the durable
enqueue: the job lives in the same row as the chain data, so a crash between the
202 response and grading cannot lose it — unlike the previous in-memory pool.

This poller claims 'pending' rows with FOR UPDATE SKIP LOCKED (safe to run in
several processes at once), grades each against the org's configured policy with
the judge(s) the org routes to (`_judge_verdict`: gemini, openai or qwen, on the
key `judge_routing` names, with the deterministic rules engine when no judge
answers), and writes the verdict back, marking the row 'graded'. Stuck 'in_progress' rows (a worker died mid-job) are reclaimed
after grading_stuck_seconds; after grading_max_attempts failures a row is parked
in 'failed' — a human-visible dead-letter, never silently dropped.

RLS note: the poller must connect as a role that BYPASSES RLS (the docker 'foxy'
superuser does) so its cross-org claim query sees every org's rows. #420 · the
per-row grading write-back and the human-review filing do not keep that power:
each runs inside `auth._scope_org` (the `app.current_org` GUC and `SET LOCAL ROLE
foxy_app`, both transaction-local), so the org's RLS policy decides what they may
touch. The claim, the failure handler, the side loops and the partition job keep
the superuser (the owner's option (a), 2026-09-29).
"""

from __future__ import annotations

import json
import logging
import random
import signal
import threading
import time
import uuid
import hashlib
from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session


from . import auth
from . import gemini
from . import judge
from . import judge_routing
from . import org_notifications
from . import openai_judge
from . import policy_engine
from . import qwen_judge
from . import user_notifications
from . import webhook_delivery
from .anchor import (_ANCHOR_ALERT_STATE, alert_on_anchor_problems, anchor_admin,
                     anchor_all_due, notify_if_anchoring_stalled)
from .config import get_settings
from .paused_reasons import PAUSED_REASON_PREFIXES
from .schemas import Verdict
from .verdicts import BREACH_SQL, is_breach
from .db import SessionLocal
from .models import AuditEvent, OrgPolicy
from .policy_snapshot import JUDGE_POLICY_KEYS, judge_policy_config, policy_snapshot_hash

log = logging.getLogger("foxy.worker")

# Atomically claim a batch: mark pending (or stuck in_progress) rows in_progress
# and return their metadata. FOR UPDATE SKIP LOCKED lets multiple pollers run.
_CLAIM_SQL = text(
    """
    UPDATE audit_logs
       SET grading_status     = 'in_progress',
           grading_started_at = now(),
           grading_attempts   = grading_attempts + 1
     WHERE id IN (
           SELECT id FROM audit_logs
            WHERE grading_status = 'pending'
               OR (grading_status = 'in_progress'
                   AND grading_started_at < now() - make_interval(secs => :stuck))
            ORDER BY created_at
              FOR UPDATE SKIP LOCKED
            LIMIT :batch
     )
    RETURNING id, org_id, seq, prompt_hash, response_hash,
              token_count, policy_tag, pii_signals, grading_attempts,
              chain_hash,
              event_id, client_id, client_seq, event_type, commitment_alg,
              event_metadata
    """
)

# #454 · the write-back lands only on the claim this pass holds: still in progress, and the same attempt the
# claim counted. A row another pass reclaimed (stuck past `grading_stuck_seconds`), graded or parked meanwhile is
# not this pass's to write (`_claim_lost`).
_MARK_GRADED_SQL = text(
    """
    UPDATE audit_logs
       SET gemini_verdict = CAST(:verdict AS jsonb),
           grading_status  = 'graded',
           graded_at       = now()
     WHERE id = :id
       AND grading_status = 'in_progress'
       AND grading_attempts = :attempts
    """
)
_CLAIM_NOW_SQL = text("SELECT org_id, grading_status, grading_attempts FROM audit_logs WHERE id = :id")
# #472 item 1 · `_handle_failure`'s retry and park land on the claim this pass holds too, as the write-back does: a
# pass that lost its claim and then errored must not send another pass's row round again, or park it.
_MARK_RETRY_SQL = text(
    """
    UPDATE audit_logs
       SET grading_status = 'pending'
     WHERE id = :id
       AND grading_status = 'in_progress'
       AND grading_attempts = :attempts
    """
)
_MARK_CLAIM_FAILED_SQL = text(
    """
    UPDATE audit_logs
       SET grading_status = 'failed'
     WHERE id = :id
       AND grading_status = 'in_progress'
       AND grading_attempts = :attempts
    """
)
# #420's park (`_refuse_write_back`), by `id`: it runs only once `_claim_lost` has found the claim still held, or the
# row gone or not this org's.
_MARK_FAILED_SQL = text("UPDATE audit_logs SET grading_status = 'failed' WHERE id = :id")


def _policy_config(db: Session, org_id, event_metadata: dict | None = None) -> dict | None:
    """Use an event's bound policy snapshot, with a legacy-row fallback."""
    metadata = event_metadata or {}
    snapshot = metadata.get("policy_snapshot")
    stored_hash = metadata.get("policy_snapshot_hash")
    if snapshot is not None or stored_hash is not None:
        if not isinstance(snapshot, dict) or not isinstance(stored_hash, str):
            raise ValueError("policy snapshot metadata is incomplete")
        if policy_snapshot_hash(snapshot) != stored_hash:
            raise ValueError("policy snapshot hash does not match stored policy")
        config = judge_policy_config(snapshot)
        if config is None:
            raise ValueError("policy snapshot metadata is invalid")
        return config

    # Rows written before chain V3 did not retain policy snapshots. Preserve
    # their legacy behavior rather than rewriting historical evidence.
    oid = org_id if isinstance(org_id, uuid.UUID) else uuid.UUID(str(org_id))
    policy = db.get(OrgPolicy, oid)
    if policy is None:
        return None
    return {
        "pii_detection": policy.pii_detection,
        "prompt_injection": policy.prompt_injection,
        "regulated_data_mode": policy.regulated_data_mode,
        "max_token_threshold": policy.max_token_threshold,
        # No snapshot exists on these rows, so the org's CURRENT setting is the
        # only one available. Reaches the judge for the same reason as the
        # snapshot path in policy_snapshot.judge_policy_config (P4 §A).
        "confidence_threshold": policy.confidence_threshold or "balanced",
    }


#: L62 · the four numbers `_org_history` hands a judge, in its order. Check 12 holds the handed history to them, and a
#: test holds `_org_history`'s answer to this list.
HISTORY_KEYS = ("window_days", "recent_breaches", "recent_graded", "breach_rate_pct")


def _org_history(db: Session, org_id) -> dict:
    """Compact last-7-day activity summary for the org, fed to the judge for
    temporal reasoning (5J). Aggregated from audit_logs, the append-only source
    of truth.

    This used to read the `usage_daily` rollup, which recomputes only a rolling
    48-hour window — so five of the seven days it summed held whatever partial
    counts were true when the worker last touched them. Of everywhere that
    staleness lived, this was the worst: not a chart a human can sanity-check,
    but a number handed to the AI judge as evidence, understating both the
    recent breach count and the breach rate it reasons about.

    Index `ix_audit_logs_org_created` (migration 0054) covers this predicate
    exactly, so the aggregate stays cheap enough to run per graded row.

    L33 · #619 · D2 · a breach here is the breach the Breach badge names (`verdicts.BREACH_SQL`): a row the host
    blocked or redacted is not one, so the judge is no longer told of breaches the customer's dashboard does not
    count. From now on only: nothing stores this summary, and verdicts already graded keep the reasoning they were
    graded with."""
    oid = org_id if isinstance(org_id, uuid.UUID) else uuid.UUID(str(org_id))
    row = db.execute(text(
        "SELECT COUNT(*) FILTER "
        f"         (WHERE {BREACH_SQL}) AS breaches, "

        "       COUNT(*) FILTER (WHERE grading_status = 'graded') AS graded "
        "FROM audit_logs "
        "WHERE org_id = :oid AND created_at >= now() - INTERVAL '7 days'"),
        {"oid": oid}).mappings().first()
    breaches, graded = int(row["breaches"]), int(row["graded"])
    return {
        "window_days": 7,
        "recent_breaches": breaches,
        "recent_graded": graded,
        "breach_rate_pct": round(100.0 * breaches / graded, 1) if graded else 0.0,
    }


#: A5 — what have HUMANS already decided about THIS tag?
#:
#: `_org_history` above answers a different question and cannot answer this
#: one: it is an ORG-WIDE 7-day count of breaches, graded rows and a breach
#: rate, so it says nothing about whether this policy_tag has ever been
#: escalated or what a reviewer ruled when it was. A tag a human has cleared
#: three times should not be escalated a fourth. Bound into a callable and
#: handed to `qwen_judge.evaluate`, which offers it to the model as the
#: `check_prior_reviews` tool — so A1's human decisions feed back into the
#: agent instead of stopping at the reviewer's screen.
#:
#: 🔴 `note` IS NOT SELECTED, AND MUST NEVER BE. It is the one field a human
#: writes freely (`models.HumanReview`: "annotation, not evidence"), it is why
#: both /v1/reviews verbs require an authenticated user rather than an SDK key,
#: and a reviewer explaining a decision will quote the prompt they were shown.
#: Every column here is a COUNT. `qwen_judge._prior_reviews_payload` narrows the
#: result again at the wire boundary, so this statement AND that allowlist both
#: have to fail before a note could move — belt and braces, deliberately, for
#: the one rule this product cannot bend.
#:
#: ⚠ THE INDEX. `ix_human_reviews_org_status_created` (0072) drives this:
#: `org_id` is its leading column, and `created_at`, though third, is still
#: evaluated inside the index, so the window costs no heap access. `status` is
#: skipped rather than unused — this counts BOTH statuses, because a pending
#: escalation is as much a fact about the tag as a resolved one. `policy_tag` is
#: not in that index and cannot be: it lives on `audit_logs`, and is reached by
#: PRIMARY KEY through `audit_log_id`, once per candidate row. The candidate set
#: is one org's escalations in 30 days, small by construction — only rows a
#: judge escalated are in this table at all. No new index, and no migration.
#:
#: ⚠ THE WINDOW IS `qwen_judge.PRIOR_REVIEW_WINDOW_DAYS`, NOT A NUMBER OF THIS
#: MODULE'S OWN. That module has to state the bound to the model in the tool
#: description, so a second constant here would be a promise and a WHERE
#: clause free to drift apart — and the drift would be invisible, because
#: both halves would still work. One constant, read by the half that queries.

_PRIOR_REVIEWS_SQL = text(
    """
    SELECT COUNT(*)                                                   AS escalations,
           COUNT(*) FILTER (WHERE hr.resolution = 'cleared')          AS cleared,
           COUNT(*) FILTER (WHERE hr.resolution = 'confirmed_breach') AS confirmed_breach,
           COUNT(*) FILTER (WHERE hr.resolution = 'policy_gap')       AS policy_gap
      FROM human_reviews hr
      JOIN audit_logs   al ON al.id = hr.audit_log_id
     WHERE hr.org_id = :oid
       AND al.policy_tag = :tag
       AND hr.created_at >= now() - make_interval(days => :days)
    """
)


#: The three columns that mean a human ACTUALLY RULED on this tag.
#:
#: ⚠ `escalations` IS DELIBERATELY ABSENT, and its presence was a bug. That
#: column is an unfiltered `COUNT(*)` over `human_reviews`, so it counts rows
#: that are still PENDING — an escalation nobody has looked at yet. Gating on it
#: offered the lookup to tags no human had ruled on at all, which is the exact
#: condition this whole change exists to withhold it for.
#:
#: 🔴 AND THE RETRY CASE IS WORSE THAN MERELY WRONG. `_handle_failure` sends a
#: failed row round again, so a row whose FIRST grade filed an escalation is
#: regraded with that escalation already in the table. Gating on `escalations`
#: would then hand the judge, as "prior review history", the note it wrote about
#: this very event — a model reading its own reasoning back to itself and
#: mistaking it for corroboration from a person. The three resolution verbs are
#: written only by `POST /v1/reviews/{id}/resolve`, so they cannot say a human
#: ruled unless one did.
#:
#: ⚠ NOT `qwen_judge._PRIOR_REVIEW_COUNTS` either, and that difference is the
#: rest of the fix. That tuple is the WIRE ALLOWLIST — what may be serialised to
#: the model — and it includes `window_days`, which is always 30. Reusing it here
#: reads as the obvious de-duplication and offers the lookup on EVERY row,
#: undoing the withholding completely while looking correct. Written first as
#: exactly that mistake and caught by
#: `test_the_window_days_field_does_not_count_as_history`.
_RESOLUTION_COUNTS = ("cleared", "confirmed_breach", "policy_gap")


def _prior_reviews(db: Session, org_id, policy_tag) -> dict:
    """How humans ruled on past escalations for this org's `policy_tag`.

    ⚠ RUN IN A SAVEPOINT, and that is not decoration — but the caller it used to
    name is gone. This ran inside `qwen_judge.evaluate`, which swallowed the
    exception; it is now called eagerly by `_prior_reviews_lookup`, which catches
    it there instead. THE SAVEPOINT IS STILL LOAD-BEARING, and the reason is
    unchanged by the move: a failed statement aborts the whole Postgres
    transaction, so catching the exception is not enough on its own. Without
    `begin_nested` the grade would be computed and the write-back would then fail
    on a poisoned session, `_handle_failure` would send the row round again, and
    a lookup blip would cost the grade it was supposed to survive.

    Said plainly because a docstring that names a caller which no longer exists
    is how the next reader concludes the savepoint is vestigial and deletes it.
    `begin_nested` rolls back to the savepoint and re-raises, so the session
    `_prior_reviews_lookup` returns to is still usable.
    """
    oid = org_id if isinstance(org_id, uuid.UUID) else uuid.UUID(str(org_id))
    with db.begin_nested():
        row = db.execute(_PRIOR_REVIEWS_SQL, {
            "oid": oid, "tag": policy_tag,
            "days": qwen_judge.PRIOR_REVIEW_WINDOW_DAYS}).mappings().first()
    return {
        "window_days": qwen_judge.PRIOR_REVIEW_WINDOW_DAYS,
        "escalations": int(row["escalations"]),
        "cleared": int(row["cleared"]),
        "confirmed_breach": int(row["confirmed_breach"]),
        "policy_gap": int(row["policy_gap"]),
    }


def _prior_reviews_lookup(db: Session, org_id, policy_tag):
    """The lookup to OFFER the agentic judge, or ``None`` when it has nothing
    to say.

    ⚠ THE QUERY RUNS UP FRONT NOW, AND THE REASON IS A MEASUREMENT, NOT A
    PREFERENCE. Same payload, same tag, same model, one variable:

        lookup WITHHELD             -> human_review, risk 85
        lookup OFFERED, all zeros   -> clean, risk 5

    A5 regressed A1's escalation. Offered a history of nothing, the model got
    LESS cautious — and all-zero is the state of every tag nobody has reviewed
    yet: a new workspace, a new tag, a fresh deployment. A compliance judge that
    relaxes because no human has looked has the logic backwards, and it fails
    hardest on exactly the tenants with no history to lean on.

    `b9cb053` tried to fix this with words — the tool description and the prompt
    now both say an all-zero result must not change the decision. Re-measured
    live, the model stopped CITING the zeros and still graded clean. So the
    suppressor is not the zeros; it is being offered the tool at all. This
    removes the bias structurally instead of asking the model not to have it.

    ⚠ AND IT IS CHEAPER THAN WHAT IT REPLACES, which is why "run the query
    eagerly" is not the pessimisation it looks like. Before, the tool was always
    offered and the model spent a whole extra round trip — network, latency and
    tokens — to be told nothing. Now one indexed query (`org_id` leading,
    `ix_human_reviews_org_status_created`) replaces that round trip in the common
    case, and when the answer IS informative the callable serves the result
    ALREADY FETCHED, so the second query never happens either. The old lazy
    callable existed to avoid a query the model might not ask for; the model
    asked for it more or less always, so laziness bought nothing and cost a turn.

    ⚠ A LOOKUP BLIP STILL MUST NOT COST THE GRADE. `evaluate` swallowed the
    callable's exception before; running it here moves that risk into the
    caller's frame, so it is caught here and answered the same way an empty
    history is — the tool is withheld and the model grades on metadata. That is
    the cautious direction: a failed read must never be able to make the judge
    more relaxed than a successful one would have.

    Do NOT "simplify" this back to a lazy callable. It would restore a measured
    regression in the one direction a compliance product cannot afford.
    """
    try:
        answer = _prior_reviews(db, org_id, policy_tag)
    except Exception as exc:                     # noqa: BLE001 — type name only
        # Type name only: a database error message can quote row values, and this
        # log line is not a place content may surface.
        log.warning("prior-review lookup failed for org %s (%s); grading without "
                    "it", org_id, type(exc).__name__)
        return None
    # ⚠ `.get`, NOT `answer[key]`, AND THE READ IS THE RISK. A KeyError here is
    # raised OUTSIDE the `except` above, so it escapes into `_grade_one` and
    # marks the row failed — and it would do that for every qwen row in the
    # batch, which trips the PROCESS-WIDE circuit breaker in `_loop` and pauses
    # grading for every tenant. A missing key means the lookup's shape changed,
    # which is precisely when this must degrade rather than detonate: absent
    # reads as zero, the tool is withheld, and the grade still happens. That is
    # the promise the docstring above makes and this line is where it was
    # quietly not kept.
    if not any(answer.get(key) for key in _RESOLUTION_COUNTS):
        return None
    return lambda: answer


# ── L62 · check 12, `judge_payload`: the count at the boundary (f5-live-proof.md, section 8.2 and Amendment 10) ────
#
# Every grading the worker hands to an AI judge is counted, per workspace and UTC day, in `judge_payload_daily`, and
# so is whether what it handed held a field outside the allowed lists: the projected top level against
# `content_blind_meta`'s own `safe_keys` (read out of the function, `judge.content_blind_keys`), the record's
# `event_metadata` against `judge.SAFE_EVENT_METADATA`, the history against `HISTORY_KEYS` and the policy flags against
# `policy_snapshot.JUDGE_POLICY_KEYS`. Counts only: never a field's name or value in a row or a log line. A grading is
# "handed" only when a chosen provider `can_call`; a retried row is handed, and counted, again. Enforcement rows never
# reach a judge and are counted as `never_sent` with their write-back. Qwen's prior-review answer is built inside
# `qwen_judge` during the call, out of this boundary's reach; its keys are fixed by code (`_PRIOR_REVIEW_COUNTS` and the
# echoed tag), held by a test.
#
# The count commits in its own short transaction, scoped to the workspace like the write-back (#420), BEFORE the
# first provider call, so no transaction is open across the call (#454). A count that cannot be written raises
# `JudgeCountFailed` and nothing is handed: the row goes back to pending through `_handle_failure`, the path every
# failed grading takes, and the log names the error's type only.

#: The platform marker the first count writes (its time), read by check 12: a grading graded before it was not counted.
JUDGE_COUNT_BEGAN_MARKER = "ops.judge_payload.count_began"

_COUNT_BEGAN_SQL = text(
    "INSERT INTO platform_config (key, value) VALUES (:k, CAST(:v AS jsonb)) ON CONFLICT (key) DO NOTHING")
_COUNT_HANDED_SQL = text("""
    INSERT INTO judge_payload_daily (org_id, day, handed, unlisted, newest_unlisted_seq)
    VALUES (:o, (now() AT TIME ZONE 'UTC')::date, 1, :u, CAST(:seq AS bigint))
    ON CONFLICT (org_id, day) DO UPDATE SET
        handed = judge_payload_daily.handed + 1,
        unlisted = judge_payload_daily.unlisted + EXCLUDED.unlisted,
        newest_unlisted_seq = GREATEST(judge_payload_daily.newest_unlisted_seq, EXCLUDED.newest_unlisted_seq),
        updated_at = now()
""")
_COUNT_NEVER_SENT_SQL = text("""
    INSERT INTO judge_payload_daily (org_id, day, never_sent) VALUES (:o, (now() AT TIME ZONE 'UTC')::date, 1)
    ON CONFLICT (org_id, day) DO UPDATE SET never_sent = judge_payload_daily.never_sent + 1, updated_at = now()
""")


class JudgeCountFailed(RuntimeError):
    """L62 · check 12's count could not be written, so nothing was handed to any judge. Its message names the error's
    type only; `_handle_failure` sends the row round again."""


def _unlisted_handed(meta: dict, history: dict | None, policy_config: dict | None) -> bool:
    """Whether what is about to be handed holds a field outside the allowed lists (Amendment 10, 3)."""
    top = set(judge.content_blind_keys()) | {"event_metadata"}
    event_metadata = meta.get("event_metadata")
    if event_metadata is not None and not isinstance(event_metadata, dict):
        return True
    return bool(set(meta) - top
                or set(event_metadata or {}) - set(judge.SAFE_EVENT_METADATA)
                or set(history or {}) - set(HISTORY_KEYS)
                or set(policy_config or {}) - set(JUDGE_POLICY_KEYS))


def _hands_to_a_judge(routing) -> bool:
    """A grading is handed when at least one judge it routes to can be called (`JudgeRouting.can_call`)."""
    return any(routing.can_call(p) for p in sorted(routing.selected))


def _count_handing(db: Session, org_id, seq, unlisted: bool) -> None:
    """Count one handing for `org_id` today (UTC), and mark when counting began. Its own transaction, committed."""
    try:
        db.execute(_COUNT_BEGAN_SQL, {"k": JUDGE_COUNT_BEGAN_MARKER,
                                      "v": json.dumps(datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))})
        auth._scope_org(db, org_id)
        db.execute(_COUNT_HANDED_SQL, {"o": org_id, "u": 1 if unlisted else 0, "seq": seq if unlisted else None})
        db.commit()
    except Exception as exc:                 # noqa: BLE001 (any failure to count stops the handing)
        db.rollback()
        raise JudgeCountFailed(f"the judge payload count was not written ({type(exc).__name__})") from None


def _judge_inputs(db: Session, org_id, meta: dict) -> tuple:
    """#454 · everything the judge reads from the database, read BEFORE the network call: the org's live routing
    (its OrgPolicy row, and the BYOK keys decrypted for this call) and, for an agentic judge that can be called,
    the prior-review lookup. The same reads `_judge_verdict` made inline, with the lookup now made before the
    first provider call rather than between two of them: one indexed count, the same answer."""
    routing = judge_routing.resolve_judge_routing(db, org_id)
    prior = None
    if routing.uses_qwen and routing.can_call("qwen"):
        prior = _prior_reviews_lookup(db, org_id, judge.content_blind_meta(meta).get("policy_tag"))
    return routing, prior


def _judge_verdict(db: Session, org_id, meta: dict, policy_config: dict | None,
                   history: dict, *, inputs: tuple | None = None, count=None):
    """Grade with the judge(s) THIS org chose, on the key THEY pay for.

    Routing comes from the org's LIVE OrgPolicy row (judge_routing), never from
    the event's policy snapshot — a provider key must never touch the chain. A
    chosen provider with no usable key is skipped with the provider's own
    evaluator_unavailable verdict, so grading degrades honestly instead of
    crashing or quietly falling back to Foxy's platform key.

    Decrypted keys live only in this frame, for the duration of the call.

    #454 · `_grade_one` passes `inputs` (`_judge_inputs`, read before its transaction ended), so nothing here
    touches the database; called without them, the reads happen here first, as before.

    L62 · `count`, when given (`_grade_one` gives it), is called once with whether the projected payload holds a field
    outside the allowed lists, after the projection and before any provider, when a chosen provider can be called.
    It raises to stop the handing (`JudgeCountFailed`).
    """
    routing, prior = inputs if inputs is not None else _judge_inputs(db, org_id, meta)
    # THE OUTWARD BOUNDARY. Every provider call in this function hands `meta` to
    # a third party, so the content-blind projection happens ONCE, here, rather
    # than inside each provider module. It WAS inside one: openai_judge
    # projected, gemini.evaluate did not — it json.dumps(meta) verbatim — so the
    # DEFAULT provider received the whole event_metadata dict while a test
    # asserting content-blindness against the openai helper stayed green.
    # Projecting at the boundary closes it for both, and for the next provider
    # added below, which is the failure mode that produced this one.
    #
    # NOT where `meta` is built: policy_engine.evaluate_enforcement reads
    # decision / policy_rules / blocked_reason straight out of event_metadata
    # and none are safe-listed, so projecting there would silently empty the
    # rule ids and the reason label out of every host-enforcement verdict. The
    # in-process readers need the whole record; only the WIRE has to be narrow.
    #
    # This is also what keeps policy_tag_raw (S12) off the wire. It is the first
    # CALLER-CONTROLLED FREE-TEXT value in event_metadata — every other key is
    # bounded vocabulary: rule ids, signal labels, a version string, a hex
    # digest — and `policy=` takes any runtime string, so
    # `policy=f"hipaa-{patient_id}"` would otherwise put a patient id in a
    # third party's request body.
    #
    # ⚠ THIS NARROWED GEMINI'S GRADING INPUT, DELIBERATELY. It no longer
    # receives policy_rules or the ruleset provenance — openai never did. The
    # alternative was to exclude policy_tag_raw alone, which would have left
    # gemini structurally able to receive any key added to ingest LATER: the
    # exact hole being closed. Verdicts for gemini tenants can move as a result,
    # and the two providers now grade one event on IDENTICAL bytes, which they
    # did not before. Pinned by test_judge_content_blindness.py so nobody has to
    # rediscover it as a bug.
    meta = judge.content_blind_meta(meta)
    if count is not None and _hands_to_a_judge(routing):
        count(_unlisted_handed(meta, history, policy_config))
    verdicts = []
    if routing.uses_gemini:
        verdicts.append(
            gemini.evaluate(meta, policy_config, history=history,
                            api_key=routing.gemini_key,
                            model=routing.gemini_model)
            if routing.can_call("gemini")
            else gemini._fallback(routing.problems.get("gemini", "no_api_key")))
    if routing.uses_openai:
        verdicts.append(
            openai_judge.evaluate(meta, policy_config, history=history,
                                    api_key=routing.openai_key,
                                    model=routing.openai_model)
            if routing.can_call("openai")
            else openai_judge._fallback(routing.problems.get("openai", "no_api_key")))
    if routing.uses_qwen:
        # THE AGENTIC JUDGE, and the only one handed a lookup — the other two
        # cannot call a tool at all. `prior_reviews` is bound HERE, to this
        # session, this org and this row's tag, because `qwen_judge` imports no
        # database module and must not start: its `evaluate` docstring says why.
        #
        # ⚠ THE TAG COMES FROM THE PROJECTED `meta`, not from the raw row, so
        # the model is answered about exactly the tag it was shown. `policy_tag`
        # survives `judge.content_blind_meta`; `policy_tag_raw`, the
        # caller-controlled free-text one, does not — and must not become the
        # thing this query groups by, or S12's leak would reopen inside a
        # WHERE clause.
        #
        # ⚠ RESOLVED BEFORE THE CALL, and only on the branch that can actually
        # make one: an org with no usable Qwen key must not pay for a query whose
        # answer nothing will read.
        if routing.can_call("qwen"):
            verdicts.append(
                qwen_judge.evaluate(meta, policy_config, history=history,
                                    api_key=routing.qwen_key,
                                    model=routing.qwen_model,
                                    prior_reviews=prior))
        else:
            verdicts.append(
                qwen_judge._fallback(routing.problems.get("qwen", "no_api_key")))
    if not verdicts:
        # ⚠ NEVER reach `verdicts[0]` on an empty list.
        #
        # Q1 opened the policy API to `qwen` and to the combination words before
        # this dispatch learned them (Q3), so an org CAN store a routing word
        # that selects no branch above. `verdicts[0]` would then raise
        # IndexError — and the cost is not one org's grade. `_grade_one` counts
        # the row as a failure, and a batch that fails with zero successes trips
        # the breaker in `_loop`, which is PROCESS-WIDE: one tenant's
        # configuration would pause grading for every tenant.
        #
        # `_fallback` names no provider and stamps graded_by="none", so this
        # records an honest "nothing graded this row" instead of claiming gemini
        # ran. Read at gemini.py::_fallback rather than assumed.
        log.warning("no dispatchable judge for routing %r; the deterministic "
                    "engine will grade this row", routing.provider)
        return gemini._fallback(f"no_dispatchable_judge:{routing.provider}")
    # A LEFT FOLD, not a length test. `if len(verdicts) == 2` was correct while
    # two providers existed and silently wrong the moment a third could be
    # selected: `"all"` produces three verdicts, missed both branches, and fell
    # through to `return verdicts[0]` — discarding two grades, one of which
    # could be the breach. `judge.combine` is associative over its ladder
    # (breach > human_review > clean), so folding gives the same answer in any
    # order, and it stays correct for a fourth provider without editing here.
    result = verdicts[0]
    for verdict in verdicts[1:]:
        result = judge.combine(result, verdict)
    return result


#: Queue an escalated verdict, once per event however many times it is graded.
#:
#: ⚠ `ON CONFLICT DO NOTHING` IS THE POINT, not defensive decoration. `_grade_one`
#: is re-entered for the same row whenever `_handle_failure` puts it back to
#: 'pending' — a provider timeout, a dropped connection, a restart mid-batch — and
#: without this the reviewer's queue would grow one duplicate per retry, every one
#: of them pointing at a single event. The `uq_human_review_audit_log` constraint
#: (0072) is what the inference clause resolves against.
_QUEUE_REVIEW_SQL = text(
    """
    INSERT INTO human_reviews (id, org_id, audit_log_id, status, reason, risk_score)
    VALUES (:id, :org_id, :audit_log_id, 'pending', :reason, :risk_score)
    ON CONFLICT (audit_log_id) DO NOTHING
    RETURNING id
    """
)

#: #428 (IriusRisk IR-11) · the most NEW worklist rows one org files in 24 hours.
#:
#: Without it a tenant whose traffic makes a judge escalate, which is the Qwen
#: agent's `flag_for_human_review` above all, could bury the worklist and a real
#: escalation with it. The cap bounds the WORKLIST and never the evidence: by the
#: time the queue is touched `_grade_one` has committed the verdict and its
#: append-only `verdict` event, so an escalation past the cap is still in the
#: record. `GET /v1/reviews` counts it (`escalations_not_queued_24h`), and a row
#: that is never filed is never announced, so the cap bounds the notices too.
REVIEW_QUEUE_DAILY_CAP = 50

#: ⚠ ROWS, NOT GRADES. A retry re-enters `_grade_one` for a row already filed and
#: `ON CONFLICT` adds nothing, so a re-file is never counted twice. `org_id`
#: leads `ix_human_reviews_org_status_created`, which also carries `created_at`.
#: Counted, not locked: two graders racing at the boundary can each file one
#: row past it. The worker is one process (see `backoff_delay`), and a bound on
#: a flood does not have to be exact.
#: #431 · ONE FILING PER ORG AT A TIME. The cap was counted, not locked: two graders at the boundary each counted
#: CAP - 1, each saw room, and each filed, one row past the cap. A transaction-scoped advisory lock on the org,
#: taken before the count, puts the second grader's count after the first one's commit; the commit or rollback
#: that ends the filing releases it. Callable as `foxy_app`: the advisory-lock functions are granted to PUBLIC.
_REVIEW_CAP_LOCK_SQL = text(
    "SELECT pg_advisory_xact_lock(hashtext('foxy.review_queue_cap'), hashtext(CAST(:org_id AS text)))")

_QUEUED_24H_SQL = text(
    """
    SELECT count(*) FROM human_reviews
     WHERE org_id = :org_id
       AND created_at >= now() - interval '24 hours'
    """
)

#: The cap is on NEW rows only. An escalation already filed goes on to the
#: conflict branch as before, so a re-file at the cap can still recover a lost
#: notice (§4.6(e)).
_FILED_SQL = text("SELECT 1 FROM human_reviews WHERE audit_log_id = :audit_log_id")

#: A2 · §4.6(e). The escalation that is already filed and still needs announcing.
#:
#: Read only when the INSERT above conflicted. It is what turns the notice gate
#: from "did this attempt win the race" into "does this escalation still need
#: announcing" — a question about the escalation rather than about the caller.
#:
#: ⚠ `FOR UPDATE`, AND IT IS THE WHOLE POINT OF THIS STATEMENT. A plain SELECT
#: here reads `notified_at IS NULL`, returns, and lets the caller enqueue — and
#: two graders on one `audit_log_id` can both do that. That is not hypothetical:
#: `_CLAIM_SQL`'s `stuck` reclaim hands a row that has been claimed too long to a
#: second grader while the first may still be running. `ON CONFLICT` is reached
#: only by a RE-ENTRY on an already-filed row — a `_handle_failure` retry or that
#: reclaim — and the reclaim is the one that makes a re-entry CONCURRENT, so this
#: branch and the race are reached together. Both would read NULL, both enqueue,
#: and the duplicate "A review is waiting" email and duplicate `human_review`
#: webhook A1 removed would be back — under concurrency, where the sequential
#: test cannot see them. The lock serialises the read, and READ COMMITTED
#: re-evaluates this WHERE against the row version the winner committed, so the
#: loser wakes to `notified_at IS NOT NULL` and gets no row.
#:
#: ⚠ AND `status = 'pending'`, WHICH IS NOT TIDINESS. 0074 adds the column
#: nullable with no backfill, so EVERY row that existed before it — resolved ones
#: included — reads `notified_at IS NULL`. Without this clause a regrade would
#: email "A review is waiting" about an escalation a person had already closed on
#: the reviewer page, which is worse than the silence it is fixing.
_UNNOTIFIED_REVIEW_SQL = text(
    """
    SELECT id FROM human_reviews
     WHERE audit_log_id = :audit_log_id
       AND status = 'pending'
       AND notified_at IS NULL
     FOR UPDATE
    """
)

#: Stamped once the notice has reached the sender's queue.
#:
#: `notified_at IS NULL` is restated here as an invariant, not as the guard: what
#: actually makes this a one-way door is the row lock the SELECT above took and
#: this transaction still holds.
_MARK_REVIEW_NOTIFIED_SQL = text(
    """
    UPDATE human_reviews SET notified_at = now()
     WHERE id = :id AND notified_at IS NULL
    """
)


def _queue_and_announce_human_review(db: Session, row, verdict) -> None:
    """Put an escalated verdict in front of a person, and tell them. Never raises.

    ⚠ FILE → ENQUEUE → STAMP, IN ONE TRANSACTION HOLDING ONE ROW LOCK. The three
    steps were split across two transactions and that was wrong twice over: the
    conflict read took no lock, and the gap between reading "still unannounced"
    and recording "announced" was a window two graders could both pass through.
    They are one unit now, and the lock is what makes the gate mean anything.

      inserted           we filed it           → announce, stamp
      conflict, unlocked somebody already      → announce ONLY IF the locked row
      row came back      filed it                is still pending and unstamped
      conflict, no row   already announced, or → say nothing
                         already resolved
      new, over the cap  #428: not filed       → say nothing; log the org and
                                                 the count
      exception          nothing was written   → say nothing

    ⚠ THE ORDER IS NOT AN IMPLEMENTATION DETAIL AND MUST NOT BE "SIMPLIFIED".
    Collapsing the read and the stamp into one `UPDATE ... WHERE notified_at IS
    NULL RETURNING id` is shorter, atomic, and WRONG: it stamps BEFORE the
    enqueue, so a crash between them loses the announcement permanently — which
    is §4.6(e) again, in the code written to close it. The loss has to fall the
    other way. A duplicate notice is noise; a missing one is the defect.

    ⚠ AND HOLDING THE LOCK ACROSS THE ENQUEUE COSTS NOTHING, which is the reason
    this shape is affordable. `enqueue_escalation_notice` is a `put_nowait` on a
    bounded in-memory queue — it never touches the network, because the whole
    point of moving the notice off the grading batch was that a wedged mail
    provider must not stall the worker heartbeat. The lock is held for two
    statements and a list append.

    ⚠ A2 · §4.6(e) MOVED THE MIDDLE CASE, AND THAT IS THE WHOLE CHANGE. A1
    answered "did *this* attempt file it", which was the right correction to a
    gate that was always True: `_grade_one` is re-entered for the same row every
    time `_handle_failure` puts it back to 'pending', the unique constraint bounds
    the QUEUE at one entry and bounds the NOTICE at nothing, so a row retried
    three times sent three "A review is waiting" emails for one determination.
    What that correction also removed, unnoticed, was the duplicate's second job:
    it was a de-facto RECOVERY. Afterwards every later regrade conflicted and
    stayed silent, so a notice dropped by a full queue was dropped for good.

    So the conflict path now asks the ROW whether it has been announced, instead
    of asking the CALLER whether it did the announcing. A regrade of an
    escalation that WAS announced still sends nothing — pinned by
    `test_a_regrade_does_not_announce_the_same_escalation_twice` — and a regrade
    of one that was not gets the announcement A1 could not give it. Under
    concurrency the same two questions are answered by
    `test_a_second_grader_that_loses_the_race_announces_nothing`, and an
    escalation a person already closed is answered by
    `test_a_regrade_does_not_announce_an_escalation_a_human_already_closed`.

    ⚠ AND THE LAST CASE IS STILL NOT FIXED BY UN-GATING. Announcing an escalation
    whose insert FAILED would email about a worklist entry that is never going to
    appear, and §4.6(a) records that nothing reconciles a dropped insert — so the
    entry stays missing and the customer searches for it. A notice pointing at
    nothing is worse than silence in a product whose claim is that the record is
    complete. The fix for that path is the reconciliation sweep in §4.6(a), which
    would file the row AND, filing it, leave `notified_at` NULL for this gate.

    ⚠ THE GRADE IS ALREADY COMMITTED WHEN THIS RUNS, and that ordering is the
    contract: exactly like the breach notifier above it, a failure here must cost
    the escalation's QUEUE ENTRY and never the verdict. The escalation itself is
    already durable and already in the append-only record — `_grade_one` wrote it
    to `audit_logs.gemini_verdict` and appended the `verdict` AuditEvent carrying
    `decision="human_review"`, its reason and its risk score — so a failed insert
    loses the worklist row, not the evidence.

    ⚠ NO SECOND AuditEvent IS APPENDED HERE. The `verdict` event above already
    records this escalation, hashed and append-only; a `human_review_queued` twin
    would be the same facts under a second name. The append-only half of A1's
    two-vehicle design is the HUMAN's decision — `human_review_resolved`, written
    by `POST /v1/reviews/{id}/resolve`, which is a fact the ledger does not
    otherwise hold.

    Re-scopes RLS: `_grade_one`'s scope is transaction-local, and the commit before
    this call ended that transaction. #420 · through `auth._scope_org`, so the
    count, the insert, the lock and the stamp all run as `foxy_app` under
    `human_reviews`' policy: another org's reviews are out of this filing's reach.
    """
    try:
        auth._scope_org(db, row["org_id"])
        # #431 · and under the org's lock, so no other grader counts between this count and this commit.
        db.execute(_REVIEW_CAP_LOCK_SQL, {"org_id": str(row["org_id"])})
        # #428 · counted inside the scope just set, the one the insert runs in.
        queued = db.execute(_QUEUED_24H_SQL, {"org_id": row["org_id"]}).scalar_one()
        if (queued >= REVIEW_QUEUE_DAILY_CAP and db.execute(
                _FILED_SQL, {"audit_log_id": row["id"]}).first() is None):
            db.rollback()                 # nothing written; ends the scope
            # The org and the count, and nothing else: never the reason.
            log.warning("review queue cap reached for org %s: %s rows in 24 h, "
                        "escalation kept in the ledger but not queued",
                        row["org_id"], queued)
            return
        filed = db.execute(_QUEUE_REVIEW_SQL,
                   {"id": uuid.uuid4(), "org_id": row["org_id"],
                    "audit_log_id": row["id"],
                    # ⚠ THE SLICE IS FOR THE MERGED CASE, NOT THE TOOL CALL, AND
                    # IT TRUNCATES RATHER THAN GUARDS. `qwen_judge._escalation`
                    # already bounds its reason at 300, so on a single-judge
                    # escalation this is a no-op. An escalation that SURVIVED
                    # `judge.combine` — qwen escalating beside gemini returning
                    # clean — carries a merged reason instead: a
                    # `multi_judge_human_review: ` prefix plus both judges'
                    # 300-character reasons. Without the slice that INSERT would
                    # raise, best-effort would swallow it, and the queue would
                    # silently lose its entry precisely when two judges
                    # disagreed — the case a person most needs to see. With it,
                    # the entry always lands and the worklist's copy of a merged
                    # reason is cut at 300 characters; the full text is on the
                    # ledger row's `gemini_verdict` either way, so nothing is
                    # lost from the record, only from the worklist's preview.
                    "reason": verdict.reason[:300],
                    "risk_score": verdict.risk_score}).scalar_one_or_none()
        if filed is None:
            # ON CONFLICT DO NOTHING fired: the row is there and an earlier
            # attempt filed it. Whether that attempt's notice ever reached the
            # sender is a recorded fact now rather than an assumption — and this
            # read LOCKS the row, so the answer cannot change between reading it
            # and acting on it.
            filed = db.execute(_UNNOTIFIED_REVIEW_SQL,
                               {"audit_log_id": row["id"]}).scalar_one_or_none()
        # The INSERT path needs no explicit lock: an uncommitted insert already
        # holds the row, so a second grader's `ON CONFLICT` waits on it and then
        # takes the conflict branch above against the committed result.
        if filed is not None and org_notifications.enqueue_escalation_notice(
                row, verdict):
            db.execute(_MARK_REVIEW_NOTIFIED_SQL, {"id": filed})
        db.commit()
    except Exception as exc:                                  # noqa: BLE001
        db.rollback()
        log.warning("queueing human review for %s failed (%s)",
                    row["id"], type(exc).__name__)


def _claim_batch(db: Session, batch: int, stuck: int) -> list:
    """Claim up to `batch` rows for grading; returns their metadata mappings."""
    rows = db.execute(_CLAIM_SQL, {"batch": batch, "stuck": stuck}).mappings().all()
    db.commit()   # release the row locks before the (possibly slow) Gemini call
    return list(rows)


# ── #326 · WHAT FAIL-CLOSED DOES (owner decision 2026-09-20, option A) ─────────
#
# When no AI judge could grade an event and JUDGE_FAIL_CLOSED is on: keep the
# deterministic rules grade, but flag the row for attention and say why, where
# the customer can see it. Not refuse-to-store — the ledger must not stall — and
# not a second grade: the rules verdict IS the grade, still `graded_by="rules"`,
# still carrying `evaluator_unavailable_reason`.
#
#   switch | rules says   | stored decision | policy_breach          | fail_closed
#   off    | anything     | as rules        | as rules               | false  (today)
#   on     | clean        | human_review    | false — as the rules said | true
#   on     | human_review | human_review    | as rules               | true
#   on     | breach       | breach          | true — the rules said so | true
#
# The switch NEVER LOWERS a decision: the ladder is a max() over the rank, so a
# rules breach stays a breach. It lifts the floor to human_review. IT NEVER
# TOUCHES policy_breach: in this codebase that field IS the breach — the
# dashboard pill, /v1/stats breaches and clean rate, the Passport's
# breach_events, the ?verdict=breach filter, _org_history's breach rate fed
# back to the judge, the breach emails and the breach webhook all read it —
# and judge.validate quarantines a human_review carrying it (the first cut of
# this set it on every flagged row and was caught in review, 2026-09-21). The
# flag is decision=human_review + fail_closed=True. `reason` gains a
# `fail_closed:` prefix for a human reading the raw JSON; `fail_closed` is the
# field code keys on.
#
# CONSEQUENCE, stated not hidden: a flagged CLEAN row takes the human_review
# path below and only that — a review-queue row, an escalation notice, a
# human_review webhook — never the breach path. During a judge outage with the
# switch on that is one escalation per event. A flagged BREACH row takes the
# breach path only, exactly as it would have without the switch.
#
# ⚠ ONLY THIS BRANCH. judge.combine, apply_rules_floor, validate and every
# provider `_fallback` are untouched; the providers' own `policy_breach=True`
# branch under the switch was dead code before this and stays dead — the
# worker replaces the whole `evaluator_unavailable` verdict before anything
# reads it. Fail-open (the default) is byte-identical to before: see
# tests/integration/test_judge_fail_closed.py, which pins that verdict.
# Full spec: foxy-extras/plans/judge-fail-closed.md.
_FAIL_CLOSED_RANK = {"clean": 0, "human_review": 1, "breach": 2}


def _fail_closed(rules: Verdict) -> Verdict:
    """The rules grade, lifted to at least human_review and flagged."""
    decision = max(("human_review", rules.decision),
                   key=lambda d: _FAIL_CLOSED_RANK.get(d, 0))
    return rules.model_copy(update={
        "decision": decision, "fail_closed": True,
        "reason": "fail_closed:" + rules.reason,
    })


def _refuse_write_back(db: Session, row, rowcount: int) -> None:
    """#420 · the scoped write-back matched no row. The claimed `org_id` does not own
    this `audit_logs` row, or the row is gone (a workspace purged mid-grade).

    Rolled back, so no verdict and no `AuditEvent` land, and the caller returns
    before any notice. Recorded where operators look: an ERROR here, then the row
    parked in 'failed', the dead-letter the admin console lists and the failed-row
    alert counts. Parked at once rather than retried: a refusal is not transient,
    and another judge call would only be refused again.

    It cannot loop. A 'failed' row is never claimed again (`_CLAIM_SQL` takes only
    'pending' and stuck 'in_progress'). If the park itself cannot be written, the
    error reaches the poller's `_handle_failure`, whose attempt cap parks the row by
    `grading_max_attempts`, and every reclaim counts an attempt.

    The park runs after the rollback, so as the poller's own superuser, like the
    failure handler, and by `id`: the row's own. A row that is gone parks nothing."""
    db.rollback()
    log.error("grading write-back REFUSED for %s: %s row(s) under org %s's scope; "
              "parked as failed, with no verdict, event or notice",
              row["id"], rowcount, row["org_id"])
    db.execute(_MARK_FAILED_SQL, {"id": row["id"]})
    db.commit()


def _claim_lost(db: Session, row) -> bool:
    """#454 · the write-back matched no row: was this pass's claim lost? True when the row is still this org's but
    no longer the claim this pass holds (reclaimed, graded or parked meanwhile). Then nothing is written and the
    row is left to whoever holds it now: no verdict, no event, no notice, and no park, which would clobber another
    pass's claim. False when the row is gone or is not this org's, which `_refuse_write_back` parks (#420).
    Rolled back first, and read by `id` as the poller's own superuser, like the park."""
    db.rollback()
    now = db.execute(_CLAIM_NOW_SQL, {"id": row["id"]}).mappings().first()
    db.rollback()
    if now is None or str(now["org_id"]) != str(row["org_id"]):
        return False
    if now["grading_status"] == "in_progress" and now["grading_attempts"] == row["grading_attempts"]:
        return False
    log.warning("grading write-back skipped for %s: its claim was lost (now %s at attempt %s; this pass claimed "
                "attempt %s); nothing written", row["id"], now["grading_status"], now["grading_attempts"],
                row["grading_attempts"])
    return True


def _grade_one(db: Session, row) -> None:
    """Grade one claimed row with its org's policy and persist the verdict, or,
    when the org's scope refuses the write-back, persist nothing and park the row
    (`_refuse_write_back`)."""
    meta = {
        "prompt_hash": row["prompt_hash"],
        "response_hash": row["response_hash"],
        "token_count": row["token_count"],
        "policy_tag": row["policy_tag"],
        "pii_signals": row["pii_signals"],
        "event_id": str(row["event_id"]) if row.get("event_id") else None,
        "event_type": row.get("event_type"),
        "commitment_alg": row.get("commitment_alg"),
        "event_metadata": row.get("event_metadata"),
    }
    if row.get("event_type") in policy_engine.ENFORCEMENT_EVENT_TYPES:
        # Terminal & locally decided (blocked/redacted): the host already enforced
        # policy and there is no model response to grade. Never call the judge —
        # write a deterministic verdict from the enforcement labels instead.
        verdict = policy_engine.evaluate_enforcement(meta)
    else:
        policy_config = _policy_config(db, row["org_id"], row.get("event_metadata"))
        history = _org_history(db, row["org_id"])
        inputs = _judge_inputs(db, row["org_id"], meta)
        # #454 · NO TRANSACTION ACROSS THE JUDGE CALL. Everything the judge needs is read; the read transaction
        # ends here, so the connection is not left idle in a transaction for the seconds (or the timeout) of a
        # network call, holding back VACUUM. Rolled back: it read and wrote nothing. The write-back below begins
        # its own, inside the org's walls (#420).
        db.rollback()
        verdict = _judge_verdict(
            db, row["org_id"], meta, policy_config, history, inputs=inputs,
            count=lambda unlisted: _count_handing(db, row["org_id"], row.get("seq"), unlisted))
        # Never persist a self-contradictory or empty judge answer as a confident
        # grade — quarantine it as evaluator_unknown to keep the audit report honest.
        verdict = judge.validate(verdict)
        if verdict.decision == "unknown" and verdict.reason.startswith("evaluator_unavailable"):
            # ── #228 · THE SUBSTITUTION STAYS. WHAT IT LEAVES BEHIND CHANGES. ──
            #
            # An unreachable judge must not leave the row ungraded — the
            # deterministic engine is a real grade of this metadata and dropping
            # it would be a safety regression, not a fix. What was wrong was that
            # the swap was TOTAL: the rules verdict landed in the same column, in
            # the same shape, under a confident decision, and every trace that no
            # model had run went with the verdict it replaced. `judge_provider`
            # stayed null, which is the only thing that ever distinguished this
            # row from an AI-graded one — a null inside a JSON blob, identical to
            # the null on a row whose judge answered incoherently.
            #
            # So the replacement now carries two facts forward:
            #   graded_by="rules"                 from policy_engine — the
            #                                     POSITIVE statement of authorship
            #   evaluator_unavailable_reason      from the verdict being discarded
            #                                     — WHY the AI never ran
            #
            # Both, rather than either: "graded by rules" without the reason is
            # unactionable ("is my key broken, or does this deployment just not
            # do AI grading?"), and the reason without the authorship is the old
            # defect in a new coat — a fact about a verdict nobody can see.
            #
            # ⚠ The DECISION deliberately stays the rules engine's clean/breach.
            # Forcing it back to `unknown` would drop every breach the metadata
            # rules do catch, and this really is a grade — of the metadata, by
            # rules, which is now exactly what it says.
            verdict = policy_engine.evaluate(meta, policy_config).model_copy(
                update={"evaluator_unavailable_reason":
                        verdict.evaluator_unavailable_reason})
            # #326 · and, under the switch, the row is flagged for a human.
            if get_settings().judge_fail_closed:
                verdict = _fail_closed(verdict)
        else:
            # #231 · the judge answered. The metadata rules run ANYWAY, and a
            # rules breach outranks a judge clean/human_review: a compromised or
            # injected judge returning a coherent "clean" on an event whose own
            # pii_signals say breach must not be persisted unopposed. See
            # judge.apply_rules_floor for what the stored record says.
            verdict = judge.apply_rules_floor(
                verdict, policy_engine.evaluate(meta, policy_config))
    # #420 · THE WRITE-BACK RUNS INSIDE THE ORG'S WALLS. `auth._scope_org` sets the
    # GUC and drops to `foxy_app` for the rest of this transaction, so RLS decides
    # what the UPDATE and the event insert may touch: this org's rows and no
    # other's. Both reset at the commit (or the rollback) below.
    auth._scope_org(db, row["org_id"])
    marked = db.execute(_MARK_GRADED_SQL,
                        {"id": row["id"], "verdict": json.dumps(verdict.model_dump()),
                         "attempts": row["grading_attempts"]})
    if marked.rowcount != 1 and _claim_lost(db, row):
        return
    if marked.rowcount != 1:
        # The claimed org does not own this row, or it is gone. Nothing of this
        # grade may land: no verdict, no event, no notice.
        _refuse_write_back(db, row, marked.rowcount)
        return
    if row.get("event_type") in policy_engine.ENFORCEMENT_EVENT_TYPES:
        # L62 · check 12: an enforcement row never reaches a judge; counted with its own write-back.
        db.execute(_COUNT_NEVER_SENT_SQL, {"o": row["org_id"]})
    payload = verdict.model_dump()
    event_blob = json.dumps({"audit_log_id": str(row["id"]),
                             "event_type": "verdict", "payload": payload,
                             "parent_chain_hash": row.get("chain_hash", "")},
                            sort_keys=True, separators=(",", ":"))
    db.add(AuditEvent(
        org_id=row["org_id"], audit_log_id=row["id"], event_type="verdict",
        payload=payload, event_hash=hashlib.sha256(event_blob.encode()).hexdigest(),
    ))
    db.commit()
    # L46 · #629 · a breach is what the one breach rule counts (`verdicts.is_breach`: the flag, on a row the host did
    # not block or redact), the breach the badge, the stats and the Passport name; the notices keyed on the flag
    # alone. Every row the rule counts carries the flag, so none was left unsent; an enforcement row with the flag
    # set (none grades so today) would have been announced as a breach.
    breach = is_breach(payload, row.get("event_type"))
    # Fire the breach notifier AFTER the verdict is durably committed, so a notify
    # failure can never lose the grade. Best-effort — never raises into grading.
    if breach:
        # Both breach notifications are queued, never sent here.
        org_notifications.enqueue_breach_notice(row, verdict)
        # Per-user fan-out (D-S): one email per opted-in seat.
        user_notifications.enqueue_breach_alert(row, verdict)
    # ── A1 · the escalation finally has somewhere to go ──────────────────────
    #
    # ⚠ BESIDE THE BRANCH ABOVE, NEVER FOLDED INTO IT. Widening
    # `if verdict.policy_breach:` to cover an escalation would be the shortest
    # edit and the wrong one twice over: `policy_breach` is `False` on a
    # human_review BY DESIGN (`judge.py`, `schemas.py`) and `judge.validate`
    # refuses the pair, and `passport.compliant_events` excludes breaches and
    # escalations as SEPARATE named lines, each row excluded once (#317) — so a
    # human_review counted as a breach would both move a headline number on the
    # artefact a customer hands to a regulator and print it under the wrong line
    # of that document's exclusion list. A request to look at something is not a
    # finding.
    #
    # #326 · fail-closed rows obey the same rule and are why it is restated here:
    # a rules-clean row flagged under the switch is decision=human_review with
    # policy_breach False and reaches THIS branch only; a rules-breach row keeps
    # its breach and reaches the branch above only. Neither takes both.
    #
    # Read off `decision` rather than off the tool call: `judge.combine` folds
    # three providers and its ladder (breach > human_review > clean) is what
    # decides whether an escalation SURVIVED the merge. A qwen escalation beside
    # a gemini breach is a breach, and must not also queue a review.
    if verdict.decision == "human_review":
        # ⚠ AND THE ESCALATION IS ANNOUNCED, not merely filed — but ONLY IF IT
        # STILL NEEDS ANNOUNCING. A worklist row nobody is told about is the same
        # defect A1 exists to close wearing a different hat. The insert above is
        # best-effort by design, so the notice stays gated on its result: nothing
        # reconciles a dropped insert (plan §4.6(a)), and an email about a queue
        # row that will never exist sends the customer looking for something that
        # is not there. Queued, never sent here — the same contract as the breach
        # notices above.
        #
        # ⚠ THE THREE STEPS ARE ORDERED AND SERIALISED, AND THAT IS THE FIX
        # (§4.6(e)). File, then enqueue, then stamp — one transaction, one row
        # lock — so a regrade of an announced escalation is silent, a regrade of
        # a dropped one recovers it, a second grader on the same row cannot do
        # both at once, and a crash between enqueue and stamp costs a duplicate
        # notice rather than the announcement itself. A2 also removes this
        # path's monopoly: the reviewer page is a PULL surface that does not
        # depend on a notice having been delivered at all.
        _queue_and_announce_human_review(db, row, verdict)
    # Outbound webhook subscriptions (P3 §F): a signed 'graded' (and 'breach')
    # event per matching subscription. QUEUED, not delivered here — this fires
    # on EVERY graded row, and one synchronous POST per subscription inside the
    # batch was the largest remaining way for a slow third party to stall the
    # worker heartbeat and trip /health/ready.
    #
    # With this, NO outbound provider call happens inside the grading batch:
    # the two emails and the webhooks all cross a queue to their own threads.
    # (That claim was previously written above the emails alone, while this
    # call was still POSTing inline — the claim is now true of the whole path.)
    webhook_delivery.enqueue_grading(
        row["org_id"], is_breach=breach,
        payload={"seq": row.get("seq"), "policy_tag": row.get("policy_tag"),
                 "decision": verdict.decision, "risk_score": verdict.risk_score,
                 "chain_hash": row.get("chain_hash")})


def _handle_failure(db: Session, row, max_attempts: int, exc: Exception) -> None:
    """A grade raised: send the row round again ('pending'), or park it ('failed') once it has had `max_attempts`.
    #472 item 1 · only on the claim this pass holds (still in progress, at the attempt it claimed), as the
    write-back (#454). A row reclaimed, graded or parked meanwhile is left to whoever holds it now: a pass that
    lost its claim and then errored writes nothing."""
    db.rollback()
    attempts = row["grading_attempts"] or 0
    sql = _MARK_CLAIM_FAILED_SQL if attempts >= max_attempts else _MARK_RETRY_SQL
    written = None
    try:
        written = db.execute(sql, {"id": row["id"], "attempts": row["grading_attempts"]}).rowcount
        db.commit()
    except Exception:
        db.rollback()
    if written == 0:
        log.warning("grading failure for %s not written: its claim was lost (this pass claimed attempt %s); "
                    "the row is left to whoever holds it: %s", row["id"], attempts, exc)
        return
    log.warning("grading %s for %s (attempt %s): %s",
                "FAILED (dead-letter)" if attempts >= max_attempts else "retry",
                row["id"], attempts, exc)


class CircuitBreaker:
    """Trips OPEN after `threshold` consecutive systemic failures and stays open
    for `cooldown` seconds (work is skipped). After the cooldown one trial is
    allowed; a success closes + resets it, a failure slides the window forward.
    Keeps the grading poller from hammering a down Gemini / burning attempts (5E.2).

    #483 · `now` is the monotonic clock's (`time.monotonic()`), at every call: a wall-clock step once cut the
    cooldown short (forward) or stretched it (backward)."""

    def __init__(self, threshold: int, cooldown: float):
        self.threshold = threshold
        self.cooldown = cooldown
        self.failures = 0
        self.opened_at: float | None = None

    def on_success(self) -> None:
        self.failures = 0
        self.opened_at = None

    def on_failure(self, now: float) -> None:
        self.failures += 1
        if self.failures >= self.threshold:
            self.opened_at = now          # (re)open, sliding the cooldown window

    def allow(self, now: float) -> bool:
        """True if work should proceed (closed, or a half-open trial post-cooldown)."""
        return self.opened_at is None or (now - self.opened_at) >= self.cooldown


# The poller's own generator, not the shared `random` module one, so nothing
# else in the process can seed away the spread. Unseeded → OS entropy.
_jitter = random.Random()


def backoff_ceiling(failures: int, base: float, cap: float) -> float:
    """Capped exponential ceiling: base, base, 2·base, 4·base … ≤ cap.

    The undithered curve, kept as its own function because it is the property
    worth asserting — monotonic non-decreasing, and never above the cap."""
    if failures <= 0:
        return base
    # #483 · the exponent stops at 1023: `2 ** 1024` cannot become a float, so a threshold above 1025 raised
    # OverflowError out of the grading loop. A float power of two is exact, so every answer below that is the same.
    return min(cap, base * 2.0 ** min(failures - 1, 1023))


def backoff_delay(failures: int, base: float, cap: float) -> float:
    """:func:`backoff_ceiling` with EQUAL JITTER — half fixed, half random.

    ⚠ THE REASON HERE IS NOT THE ONE THAT APPLIES TO THE SDK. The SDK's spool
    runs in every customer process, so an outage synchronises a whole fleet onto
    one curve and the thundering herd is real. This poller is a SINGLE process:
    deploy/docker-compose.prod.yml runs one `foxy-worker`, with a fixed
    container_name and no `replicas`, so there is no fleet here to spread.

    What jitter buys at this site is narrower, and worth stating rather than
    borrowing the other argument:

    * the poll cadence is otherwise perfectly periodic, so it can land in phase
      with a downstream per-minute rate-limit window and stay there, retrying
      into the same closed window every time;
    * the container restarts on failure, and an undithered sequence replays
      identically from zero each time it does;
    * and it stops being a single process the day anyone sets `replicas: 2`, at
      which point the fleet argument does apply and this is already right.

    Same scheme as the SDK so there is one answer to explain, and the same
    guaranteed floor: the poller never retries a downed judge immediately."""
    ceiling = backoff_ceiling(failures, base, cap)
    return ceiling / 2.0 + _jitter.uniform(0.0, ceiling / 2.0)


def _interruptible_sleep(stopping: dict, seconds: float) -> None:
    """Sleep up to `seconds`, waking promptly when shutdown is requested."""
    waited = 0.0
    while waited < seconds and not stopping["flag"]:
        time.sleep(min(1.0, seconds - waited))
        waited += 1.0


def _utc_clock(ts: float) -> str:
    """A moment as a UTC clock time, for a reason that is repeated while it stays true (A3-R4). It never raises
    (A4-R2): a moment it cannot show (a huge cooldown or back-off setting) still makes a reason, and must not end the
    grading loop."""
    try:
        return datetime.fromtimestamp(ts, timezone.utc).strftime("%H:%M:%S") + " UTC"
    except (OverflowError, OSError, ValueError):
        return "a time too far ahead to show"


def _failing_batches(n: int) -> str:
    return f"{n} failing batch{'' if n == 1 else 'es'} in a row"


def _wait_beating(stopping: dict, seconds: float, reason: str) -> None:
    """Rework 2 A2-R2 · wait `seconds` on purpose (the breaker open, the back-off), interruptibly, beating with
    `reason` as the paused reason. /health/ready then reads a worker that waits by design as alive, and the staff
    health page says why it waits; the next pass's beat clears the reason. Each beat has its own short session.

    Rework 3 A3-R3 · at most one beat per `_BEAT_EVERY`, counted from the last beat this process tried, so a run of
    short waits beats once per interval, not twice per wait; a wait beats as it ends only when a beat is due then.

    Rework 4 A4-R2 · a due beat is checked before the wait's end, so a zero-length wait (a zero poll interval) still
    beats when one is due; and the clock is read again after a beat, so a slow one (a database reconnect) never
    pushes the wait past its end, or past the time its reason states."""
    end = time.monotonic() + seconds
    due = _last_beat_at + _BEAT_EVERY
    while not stopping["flag"]:
        now = time.monotonic()
        if now >= due:
            db = SessionLocal()
            try:
                _beat(db, reason[:300])
            finally:
                db.close()
            due = now + _BEAT_EVERY        # the next one, whether this one was written or not
            now = time.monotonic()
        if now >= end:
            return
        _interruptible_sleep(stopping, min(end, due) - now)


def _anchor_loop(stopping: dict, s) -> None:
    """Anchor each org's chain head on an interval, in its OWN thread and DB
    session. Kept off the grading poll loop so a slow chain RPC (an EVM receipt
    wait can take many seconds) can never starve grading or delay the liveness
    heartbeat — 'anchoring never blocks ingest/grading'."""
    log.info("Public-chain anchoring ON (provider=%s interval=%ss)",
             s.anchor_provider, s.anchor_interval_seconds)
    while not stopping["flag"]:
        db = SessionLocal()
        try:
            n = anchor_all_due(db, s)
            if n:
                log.info("anchored %s org(s)", n)
            # A1: the STAFF chain rides the same thread. It is platform-wide,
            # so one call, not a sweep — and it is here rather than on the
            # staff-action write path, which is already platform-serialised.
            staff_anchor = anchor_admin(db, s)
            if staff_anchor is not None:
                log.info("anchored staff chain @ seq %s (%s)",
                         staff_anchor.last_seq, staff_anchor.status)
            # L63 · each workspace's newest Live proof day digest, through the same provider: at most 20 a sweep,
            # and none started once 300 s have passed since the sweep's first (rework 1), so a slow chain holds
            # the alerts below and the next ledger sweep back by at most that plus one receipt's wait
            # (proof_digest.publish_due). In its own try, so the ledger anchors' alerts below always run.
            try:
                from .proof_digest import alert_publish_failures, publish_due
                published = publish_due(db, s)
                if published:
                    log.info("published %s day digest(s)", published)
                alert_publish_failures(db, s)
            except Exception as exc:           # noqa: BLE001 (a digest must never cost a ledger anchor's alert)
                db.rollback()
                log.warning("day digest publication error (%s)", type(exc).__name__)
            # 7C: page someone if anchors are failing or the chain went stale.
            alert_on_anchor_problems(db, s, _ANCHOR_ALERT_STATE)
            # #397: and once per stall when events arrive and nothing confirms —
            # the case 7C cannot see, because a sweep that never reaches the
            # provider writes no receipt for 7C to read.
            notify_if_anchoring_stalled(db, s)
        except Exception as exc:               # noqa: BLE001 — a bad sweep must not kill the thread
            log.warning("anchor loop error: %s", exc)
        finally:
            db.close()
        # Interruptible sleep so shutdown is prompt even on a long interval.
        waited = 0.0
        while waited < s.anchor_interval_seconds and not stopping["flag"]:
            time.sleep(min(1.0, s.anchor_interval_seconds - waited))
            waited += 1.0


def _grading_role_ready(db: Session) -> bool:
    """#453 · can the login role take `db_app_role`? Every write-back does (`auth._scope_org`), so a role it
    cannot take would fail every row AFTER its judge call had been paid for, on the customer's own key, up to
    `grading_max_attempts` times a row. Asked first, by `auth.probe_app_role`, before anything is claimed. On a
    no: one error naming both roles, and False."""
    try:
        auth.probe_app_role(db)
        return True
    except Exception as exc:                     # noqa: BLE001 — any refusal pauses grading
        db.rollback()
        try:
            login = db.execute(text("SELECT session_user")).scalar_one()
        except Exception:                        # noqa: BLE001 — the name is for the log only
            login = "?"
        finally:
            db.rollback()
        log.error("grading PAUSED: the login role %r cannot take db_app_role %r (%s: %s). No row is claimed and no "
                  "judge call is made; the heartbeat is withheld, so /health/ready reports the worker stale. "
                  "The purges still run.", login, get_settings().db_app_role, type(exc).__name__, exc)
        # #472 item 3 · and why, where staff read health: the admin console's health page. The roles and the
        # exception's type only, never its message (a driver's text is not ours to show), bounded.
        reason = (PAUSED_REASON_PREFIXES["paused"] + f"the login role {login!r} cannot take db_app_role "
                  f"{get_settings().db_app_role!r} ({type(exc).__name__})")[:300]
        try:
            db.execute(text("UPDATE worker_heartbeat SET paused_reason = :reason WHERE id = 1"), {"reason": reason})
            db.commit()
        except Exception:                        # noqa: BLE001 — saying why must never stop the loop
            db.rollback()
        return False


#: #480, rework 1 A-R1 · while a pass grades, it beats once this many seconds have passed since its last beat, and
#: it always beats as it ends. Five is under the ten seconds `health.worker_stale_after` keeps above one row at any
#: poll interval (five poll intervals plus ten), so a live worker's longest silence, five seconds and then its
#: slowest row, stays inside the budget; and a batch graded in under five seconds commits one beat, not one a row.
_BEAT_EVERY = 5.0
_BEAT_SQL = text("UPDATE worker_heartbeat SET beat_at = now(), paused_reason = :reason WHERE id = 1")
#: Rework 3 A3-R3 · when this process last tried to beat (monotonic), written or not: the waits beat at most once per
#: `_BEAT_EVERY` from it, across one wait and the next.
_last_beat_at = float("-inf")


def _beat(db: Session, reason: str | None = None) -> None:
    """Liveness heartbeat (busy OR idle) so /health/ready can detect a dead/stuck worker before the grading queue
    backs up silently. A pass's beat clears a paused reason: the pass that beats has passed its role probe. A
    worker that waits on purpose beats with the reason it waits (rework 2 A2-R2, `_wait_beating`).

    Rework 1 A-R1 · it never raises. A beat that fails is rolled back and logged, and grading carries on: the next
    beat tries again, and if they keep failing /health/ready sees the silence."""
    global _last_beat_at
    _last_beat_at = time.monotonic()
    try:
        db.execute(_BEAT_SQL, {"reason": reason})
        db.commit()
    except Exception as exc:   # noqa: BLE001 (a heartbeat must never cost a batch)
        try:
            db.rollback()
        except Exception:      # noqa: BLE001 (the connection may be gone; the next row will say so)
            pass
        log.warning("heartbeat not written (%s); grading carries on", type(exc).__name__)


def _grading_pass(db: Session, s, breaker: "CircuitBreaker") -> list:
    """One pass of the grading loop: the role probe (#453), then the claim, the grades with a heartbeat after each
    (#480), and the breaker. Returns the rows it claimed. A failed probe claims nothing, grades nothing and beats
    nothing. The purges are not here: they run in `usage_loop`'s own thread."""
    if not _grading_role_ready(db):
        return []
    rows = _claim_batch(db, s.grading_batch_size, s.grading_stuck_seconds)
    ok = fail = 0
    for row in rows:
        try:
            _grade_one(db, row)
            ok += 1
        except Exception as exc:   # noqa: BLE001 — never let one row kill the loop
            _handle_failure(db, row, s.grading_max_attempts, exc)
            fail += 1
        # #480 · a beat while the batch is graded, once `_BEAT_EVERY` has passed (rework 1 A-R1). One row can wait on
        # every judge its org routes to, each to its timeout, so a beat per batch left a live worker silent for up
        # to a batch of such rows. Each row ends its own transaction first, so a beat commits nothing of the row's.
        # Rework 4 A4-R1 · counted from the last beat this process tried (`_last_beat_at`, the waits' clock too), not
        # from the pass's start: a wait beats as it ends only when one is due, so the pass may start up to five
        # seconds after the last beat.
        if time.monotonic() - _last_beat_at >= _BEAT_EVERY:
            _beat(db)
    _beat(db)                      # busy or idle, the pass ends with a beat
    if rows:
        # A whole batch failing with none graded => Gemini is likely down
        # (systemic) → trip the breaker; any success closes it.
        if ok == 0 and fail > 0:
            breaker.on_failure(time.monotonic())
        else:
            breaker.on_success()
    # NOTE: public-chain anchoring runs in its own thread (_anchor_loop),
    # NOT here — a slow chain RPC must never stall grading or the heartbeat.
    return rows


def run_forever() -> None:
    """Poll the outbox until interrupted. Entry point for `app.worker_main`."""
    s = get_settings()
    log.info("Foxy grading poller started (interval=%ss batch=%s)",
             s.grading_poll_interval, s.grading_batch_size)

    stopping = {"flag": False}

    def _stop(*_):
        stopping["flag"] = True

    try:
        signal.signal(signal.SIGINT, _stop)
        signal.signal(signal.SIGTERM, _stop)
    except ValueError:
        pass   # not the main thread (e.g. a lifespan-daemon fallback)

    if s.anchor_enabled:
        threading.Thread(target=_anchor_loop, args=(stopping, s),
                         name="foxy-anchor", daemon=True).start()

    # Usage rollups + traffic-partition maintenance run in their own thread so a
    # slow rollup never stalls grading or the liveness heartbeat.
    from .usage import usage_loop
    threading.Thread(target=usage_loop, args=(stopping, s),
                     name="foxy-usage", daemon=True).start()

    # Org-policy breach notices, own thread + session. NOT gated on
    # user_notifications_enabled: that switch governs the per-user preference
    # fan-out, and using it to also silence a tenant's configured policy notice
    # would disable a paid feature by accident.
    from .org_notifications import org_notifications_loop
    threading.Thread(target=org_notifications_loop, args=(stopping, s),
                     name="foxy-org-notifications", daemon=True).start()

    # Outbound webhook subscriptions, same shape and same reason: this fires on
    # every graded row, so it must never POST from the grading batch.
    from .webhook_delivery import webhook_delivery_loop
    threading.Thread(target=webhook_delivery_loop, args=(stopping, s),
                     name="foxy-webhooks", daemon=True).start()

    # Per-user breach alerts + weekly digest + key-rotation reminders (D-S), own
    # thread + session so a slow mail provider never stalls grading.
    if s.user_notifications_enabled:
        from .user_notifications import user_notifications_loop
        threading.Thread(target=user_notifications_loop, args=(stopping, s),
                         name="foxy-user-notifications", daemon=True).start()

    # L52 · C · #650 · a refund ends the subscription it paid for: the webhook leaves a marker row and this cancels at
    # Paddle. Own thread + session: a Paddle call can take seconds and must never stall grading or the heartbeat.
    from .refund_cancels import refund_cancel_loop
    threading.Thread(target=refund_cancel_loop, args=(stopping, s),
                     name="foxy-refund-cancels", daemon=True).start()

    # #309 · backup-missed check, own thread + session: the newest backup.sh
    # dump's mtime (and the host script's snapshot marker) through the read-only
    # mount. Logs that it is OFF, and returns, when BACKUP_DIR is unset.
    from .backup_check import backup_check_loop
    threading.Thread(target=backup_check_loop, args=(stopping, s),
                     name="foxy-backup-check", daemon=True).start()

    # L54 · Live proof's hourly pass (app/proof.py), own thread + sessions: the weekly recompute of a long chain from
    # genesis takes minutes and must hold up neither the purges (usage_loop) nor grading.
    from .proof import proof_loop
    threading.Thread(target=proof_loop, args=(stopping, s),
                     name="foxy-proof", daemon=True).start()

    _grading_loop(stopping, s)
    log.info("Foxy grading poller stopped")


def _grading_loop(stopping: dict, s) -> None:
    """The grading poller's own loop, until `stopping` is set: a pass, then the wait the pass calls for. Its own
    function (rework 2) so it can be driven, threads aside."""
    # Circuit-breaker so a Gemini outage doesn't hammer the API or burn attempts:
    # when whole batches keep failing, trip open and back off (5E.2).
    breaker = CircuitBreaker(s.grading_breaker_threshold, s.grading_breaker_cooldown)
    while not stopping["flag"]:
        now = time.monotonic()
        if not breaker.allow(now):
            # Open: wait out the cooldown, beating (A2-R2), so the wait does not read as a dead worker. Rework 4 A4-R3:
            # to the cooldown's end exactly, so the time the reason states is when the next try (the half-open
            # trial) happens. #483 · the wait is sized on the monotonic clock it runs on; only the time the reason
            # states is read from the wall.
            wait = breaker.opened_at + breaker.cooldown - now
            _wait_beating(stopping, wait,
                          PAUSED_REASON_PREFIXES["waiting"] + "the circuit breaker opened after "
                          f"{_failing_batches(breaker.failures)}; it tries again at {_utc_clock(time.time() + wait)}")
            continue
        rows: list = []
        db = SessionLocal()
        try:
            rows = _grading_pass(db, s, breaker)
        except Exception as exc:           # noqa: BLE001 — claim/DB hiccup: back off
            db.rollback()
            log.warning("poll loop error: %s", exc)
        finally:
            db.close()
        # Idle → poll interval; systemic failures → capped exponential backoff.
        # Interruptible so SIGTERM drains the in-flight batch then exits promptly.
        if not rows:
            _interruptible_sleep(stopping, s.grading_poll_interval)
        elif breaker.failures > 0 and breaker.allow(time.monotonic()):
            # Rework 4 A4-R3 · "slowed" only while the breaker is closed. A pass that opened it goes straight to the
            # open breaker's wait at the top of the loop, which names the cooldown's end, not a back-off time.
            delay = backoff_delay(breaker.failures, s.grading_poll_interval, s.grading_max_backoff)
            _wait_beating(stopping, delay,
                          PAUSED_REASON_PREFIXES["slowed"] + f"{_failing_batches(breaker.failures)}; "
                          f"the next try is at {_utc_clock(time.time() + delay)}")
