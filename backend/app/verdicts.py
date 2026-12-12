"""What a stored verdict says about compliance, read one way by every surface that reports it (#545).

The Compliance Passport counts a graded row as a compliant pass only when it is no breach, no "could not determine"
and no escalation (`routers/passport.py`). `GET /v1/verify/hash/{h}` (`routers/verify.py`) called every graded row
without `policy_breach` "safe", the other two included, and the dashboard and the desktop printed that in the ok
tone. Both now read the two rules from here, so the card and the Passport cannot disagree about one row.

L33 · #619 · and the breach, the owner's D2 (2026-10-28): THE BADGE WINS EVERYWHERE. A row the host blocked or
redacted (an enforcement event type) is not a breach in any count, whatever its verdict says, as both ledgers' badges
read it (`logs._CATEGORY`, the dashboard's `verdictOf`, the desktop's `verdict_of`). `is_breach` is the rule in
Python, `BREACH_SQL` the same rule for the hand-written SQL (the usage rollup, the weekly digest, the judge's 7-day
history), and `logs.BADGE_BREACH` the same rule as a SQLAlchemy expression for the ORM counts.
"""

from __future__ import annotations

from .policy_engine import ENFORCEMENT_EVENT_TYPES

#: L33 · #619 · `is_breach` over `audit_logs` in raw SQL, for a `FILTER (WHERE ...)` or a `WHERE`. `event_type` is
#: nullable, so it is coalesced: `NULL NOT IN (...)` is NULL, which would drop an ordinary row from the count.
BREACH_SQL = ("(gemini_verdict->>'policy_breach' = 'true' AND COALESCE(event_type, '') NOT IN ("
              + ", ".join(f"'{t}'" for t in sorted(ENFORCEMENT_EVENT_TYPES)) + "))")


def is_breach(verdict: dict | None, event_type: str | None) -> bool:
    """#619 · a breach as the Breach badge names one: the verdict says `policy_breach` and the host did not block or
    redact the row. A prevented egress is never a breach (the Passport's section 02 says so in words)."""
    return bool((verdict or {}).get("policy_breach")) and event_type not in ENFORCEMENT_EVENT_TYPES


def is_unknown(verdict: dict) -> bool:
    """The evaluator could not determine a verdict: an honest "could not determine", never a pass. `decision`
    unknown, or a reason the worker writes when no judge answered (`evaluator_unavailable`) or a provider's answer
    was quarantined (`evaluator_unknown`)."""
    reason = str(verdict.get("reason") or "")
    return (verdict.get("decision") == "unknown"
            or reason.startswith("evaluator_unavailable")
            or reason.startswith("evaluator_unknown"))


def is_escalated(verdict: dict) -> bool:
    """Escalated for human review. A row that is also an unknown is counted as the unknown, once."""
    return not is_unknown(verdict) and verdict.get("decision") == "human_review"
