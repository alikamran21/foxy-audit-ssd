"""Why grading waits: the vocabulary of `worker_heartbeat.paused_reason` (cut-over prep, reworks 3 and 4).

The worker writes a paused reason that starts with one of these prefixes, by kind, and a reader tells the kinds apart
by the prefix (`paused_kind`), never by the sentence after it:

* paused: the role probe (#453). Grading has stopped until the role is fixed, and the beat is withheld.
* waiting: the circuit breaker is open. Grading resumes by itself, and the worker beats while it waits.
* slowed: the back-off after a failing batch, with the breaker closed. The same.

Its own module, below the routers (rework 4 A4-R9), so the grading worker and the staff health API share it and the
worker imports no router.
"""
from __future__ import annotations

PAUSED_REASON_PREFIXES = {"paused": "grading paused: ", "waiting": "grading waiting: ", "slowed": "grading slowed: "}


def paused_kind(reason: str | None) -> str | None:
    """The kind a paused reason was written as, or None while the worker grades. A reason with none of the prefixes
    is not one this worker writes, and reads as "paused", the cautious answer."""
    if not reason:
        return None
    return next((kind for kind, prefix in PAUSED_REASON_PREFIXES.items() if reason.startswith(prefix)), "paused")
