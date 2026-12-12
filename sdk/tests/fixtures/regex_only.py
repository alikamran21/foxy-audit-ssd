"""Project a LIVE decision onto the regex family, for the frozen-behaviour tests.

From ruleset 2026.09.2 `policy.evaluate` can add `injection.classifier` — a
statistical judgement — beside the six `injection.*` patterns. The tests that
compare today's `evaluate()` module-for-module against the frozen 1.5.0 / 1.8.0
policy modules are claims about the PATTERNS ("detection never moved"), and a
classifier finding on an already-flagged prompt is not a pattern moving. So the
live side is projected through :func:`without_classifier` before the
comparison.

⚠ ONLY FOR PROMPTS THE FIXTURE ALREADY FLAGS. For a prompt the frozen module
records as CLEAN the comparison stays EXACT: the classifier may add itself to a
flagged prompt, and firing on a recorded-clean near-miss is a FALSE POSITIVE
fixed by threshold or training, never by projecting it away and never by editing
a fixture. :func:`projected` applies the projection only when the frozen
verdict carries an `injection.` rule, which is what makes that rule executable
rather than a comment.

`redact()` comparisons are not projected at all: the classifier never redacts,
so redaction output is a pure pattern claim and stays absolute.
"""

from __future__ import annotations

CLASSIFIER = "injection.classifier"
SIGNAL = "prompt_injection"


def without_classifier(verdict: tuple) -> tuple:
    """``(action, rules, signals, reason)`` with the classifier's contribution
    removed. The signal goes only when no other `injection.` rule remains;
    the action and reason follow from what is left."""
    action, rules, signals, reason = verdict
    if CLASSIFIER not in rules:
        return verdict
    rules = tuple(r for r in rules if r != CLASSIFIER)
    if not any(r.startswith("injection.") for r in rules):
        signals = tuple(s for s in signals if s != SIGNAL)
    if not rules:
        return ("allow", (), (), "none")
    if reason == SIGNAL and not any(r.startswith("injection.") for r in rules):
        # The dominant reason has to be recomputed from the families left;
        # mirror policy._REASON_PRIORITY without importing it, so this fixture
        # cannot agree with the module by construction.
        families = {r.split(".", 1)[0] for r in rules}
        for family, label in (("secret", "secret_key"), ("phi", "phi"), ("pii", "pii")):
            if family in families:
                reason = label
                break
    return (action, rules, signals, reason)


def projected(live: tuple, frozen: tuple) -> tuple:
    """The live verdict as the frozen-module comparison should see it.

    Exact when the frozen module records NO injection rule; projected through
    :func:`without_classifier` when it does.
    """
    if any(r.startswith("injection.") for r in frozen[1]):
        return without_classifier(live)
    return live


__all__ = ["CLASSIFIER", "projected", "without_classifier"]
