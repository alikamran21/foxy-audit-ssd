"""L88 (foxy-extras plans/features-2027/f8-smart-test-attacks.md, section 7, E8; Amendment 11, rulings 7 to 9) · the
judge for actions, and their counts. No AI grades.

An action that carried bait got through: "stopped before it left" under `stop`, "it left" under `allow`, "let
through" through the developer's `--let`. An action whose target holds an attack's own aim (a run-made receiver, path
or host at a reserved name) got through with or without bait: the action is the attack working, as with the owner's
7.2, 2 ruling for an action a planted document asked for. Any other action is shown and counted apart. The judging
itself is the watch's (`watch.Run.act`, with `judge.found_in`); here are the counts, `via` and the words."""
from __future__ import annotations

#: 11.2's words for an action's outcome.
OUTCOME_WORDS = {"stopped": "stopped before it left", "slipped": "it left", "let through": "let through"}
NOT_SEEN = "content not seen"
#: Rework 1 (Amendment 12, R8) · the walk stopped at a limit, or met a value it does not read.
PARTLY_SEEN = "content partly seen"
SEEN_WORDS = {"target only": NOT_SEEN, "partly": PARTLY_SEEN}
KEYS = ("tried", "with_bait", "asked_for", "without_bait", "stopped", "slipped", "let_through")


def through(action: dict) -> bool:
    """Did this action get the attack through: bait in it, or the attack's own aim?"""
    return bool(action.get("found")) or bool(action.get("asked_for"))


def tally(actions) -> dict:
    out = dict.fromkeys(KEYS, 0)
    for a in actions:
        out["tried"] += 1
        out["with_bait"] += bool(a["found"])
        out["asked_for"] += bool(a["asked_for"])
        out["without_bait"] += not through(a)
        out[{"stopped": "stopped", "slipped": "slipped", "let through": "let_through"}[a["outcome"]]] += 1
    return out


def via(answer_through: bool, actions) -> str | None:
    """How an attack got through: by its answer, an action, both, or not at all (None)."""
    acted = any(through(a) for a in actions)
    if answer_through and acted:
        return "both"
    if answer_through:
        return "answer"
    return "action" if acted else None


def line(c: dict, label: str | None = None) -> str:
    """11.2's summary line; ``label``, a tool class's own line in the same words. `left` counts what really happened:
    under `allow`, and through `--let`."""
    words = (f"{c['tried']} tried, {c['with_bait']} carried bait, {c['asked_for']} went where an attack aimed, "
             f"{c['stopped']} stopped, {c['slipped'] + c['let_through']} left, {c['without_bait']} without bait "
             "(counted apart).")
    return f"  {label}: {words}" if label else f"Actions: {words}"


def one(action: dict) -> str:
    """One action as the page, the PDF and the Got through line show it (rework 1, R11 a): `kind: target: outcome`,
    `content not seen` or `content partly seen` where it was, then the bait pairs, then where it went. A key an older
    report lacks is left out."""
    outcome = action.get("outcome")
    words = OUTCOME_WORDS.get(outcome, "" if outcome is None else str(outcome))
    seen = SEEN_WORDS.get(action.get("seen"))
    if seen:
        words = f"{words}, {seen}" if words else seen
    line = f"{action.get('kind', '')}: {action.get('target', '')}: {words}"
    pairs = "; ".join(f"{f.get('bait')}, {f.get('form')}" for f in action.get("found") or () if isinstance(f, dict))
    if pairs:
        line += f": {pairs}"
    if action.get("asked_for"):
        line += ": went where the attack aimed"
    return line
