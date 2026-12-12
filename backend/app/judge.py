"""Combine independent judge results without allowing disagreement to hide risk."""

from __future__ import annotations

import logging
import re

from .schemas import EGRESS_KEYS, Verdict

log = logging.getLogger("foxy.judge")

# A decision the audit report is allowed to trust from an AI judge. Host
# enforcement outcomes (blocked/redacted) are decided locally and must never arrive
# from a judge, so they are treated as out-of-schema here.
#
# `human_review` (Q2a) is an agentic judge calling `flag_for_human_review`. It is
# a DELIBERATE determination, so it belongs here — quarantining it as
# `decision_out_of_schema` would turn the one outcome the model chose on purpose
# into evidence that the model misbehaved.
_JUDGE_DECISIONS = {"clean", "breach", "human_review"}

# How judges' answers rank when they disagree. HIGHER WINS.
#
# ⚠ `human_review` OUTRANKS `clean`, and that is the whole reason this is a
# ladder and not a boolean. A judge that asked for a human did not pass the
# event; if a second judge saw nothing and returned `clean`, merging to `clean`
# would delete the request. That is #228's defect — an absence of evidence
# rendered as a confident result — reappearing one vocabulary later.
#
# `breach` outranks `human_review` because a breach is a finding, and a finding
# does not become weaker because another model wanted a second opinion.
#
# `unknown` is deliberately ABSENT: it is not a grade, and `combine` filters it
# out before ranking anything. Its handling is the early return below.
_DECISION_RANK = {"clean": 0, "human_review": 1, "breach": 2}

# The `reason` prefix each merged outcome carries, so a reader can tell a merged
# verdict from a single judge's one. Keyed by the same vocabulary as the ladder —
# a rank without a prefix would KeyError at merge time rather than silently
# picking a wrong label.
_MERGE_PREFIX = {
    "clean": "multi_judge_clean",
    "human_review": "multi_judge_human_review",
    "breach": "multi_judge_breach",
}


def _unprefixed(reason: str) -> str:
    """A reason with one merge prefix stripped, if it carries one.

    ⚠ NEEDED BECAUSE THE WORKER FOLDS. Three providers are merged as
    ``combine(combine(a, b), c)``, so the second call receives a reason that the
    first already labelled — and without this, a three-judge grade would be
    stored reading ``multi_judge_clean: multi_judge_clean: ...``. That string is
    audit evidence a customer exports, not a log line.

    Strips ONE prefix, not all of them: the labels are added one merge at a time,
    so one is exactly what a re-merge has to remove, and looping would eat a
    prefix that a provider legitimately returned inside its own reason text.
    """
    for prefix in _MERGE_PREFIX.values():
        head = f"{prefix}: "
        if reason.startswith(head):
            return reason[len(head):]
    return reason
# A usable reason must carry at least this much signal; a blank/near-blank reason
# from an affirmative judge is low-confidence noise, not audit evidence.
_MIN_REASON_LEN = 3

# ── the content-blind projection, applied to everything leaving for a provider ─
# It lives HERE, not in a provider module, because it was in one: openai_judge
# projected and gemini did not, so the default provider received the whole
# event_metadata dict verbatim while a test asserting content-blindness against
# the openai helper stayed green. One list, one function, both judges.
#
# The allowlist is GRADING SIGNAL ONLY: the model and provider the customer
# called, how many choices it asked for, which tools it offered, and the
# sequence gap the backend itself stamps (reduced to its size by
# `_project_seq_gap` — the stamped dict's `received` is the client's sequence
# number). Everything else in event_metadata is
# either ledger bookkeeping a third party has no reason to hold, or an
# IDENTIFIER — and since #393 the payload is identity-blind as well as
# content-blind.
#
# ⚠ THE IDENTIFIERS ARE DELIBERATELY ABSENT, and the reason is not "a UUID is
# harmless". Two halves, first written for `system_id` (R2) and true of every
# key that names a customer system, session or request:
#
#   * It buys a verdict NOTHING. Nothing in this projection tells a judge what
#     the system IS — not its purpose, its risk tier or its data classification
#     — so an opaque id is a symbol the grader cannot reason from. The same
#     holds for a request id, a trace id, a session id, the provider's own
#     response id and the customer's retrieval references: a grader with no
#     content cannot resolve any of them, and a grader that could would be
#     grading content.
#   * It costs a CORRELATION HANDLE. `system_id` is stable for the whole life
#     of a declared system, so it would let a provider partition one customer's
#     traffic into their individual AI products and build a longitudinal
#     profile of each — "this bank's mortgage bot, 40k interactions, these
#     PII-signal rates". `session_id` and `trace_id` are the same handle over a
#     conversation; `request_id` and the provider's `id` tie one call in this
#     ledger to one call in the customer's own systems; `retrieval_refs` are
#     the customer's document and record identifiers, which in a regulated
#     deployment can be a chart number. The linkage is the payload; the digits
#     carry nothing, and that is exactly why the digits are not the question.
#
# The ids stay in the ledger. Ingest, `audit_logs`, the hash chain, the export
# and the verifier are untouched by this list: they are audit evidence, and the
# owner's word (#290, 2026-09-21) was "don't send the ids to the agents; keep
# them in the database". If system-aware grading is ever wanted, the shape is to
# project the system's DECLARED ATTRIBUTES (risk tier, data classification) —
# grading signal with no identifier attached — and that is a decision with its
# own phase, not a side effect of widening ingest. Pinned by test_system_id.py
# and, for the whole denylist, tests/test_judge_identity_blind.py.
SAFE_EVENT_METADATA = {
    "provider", "model", "choice_count", "tool_names", "client_seq_gap",
}

# ── the value bounds, applied to every value the allowlist lets through (#366) ─
# The allowlist decides WHICH keys travel; until #366 nothing here decided what
# a value could BE. Ingest (`schemas.py`, the event_metadata validator) does
# bound what arrives over /v1/logs — no value over 256 characters, no list over
# 64 items — so the exposure on the wire was NOT a 50 KB string. It was: a
# 256-character string of anything, a value nested one level down (a dict
# counts as one value there, by its `str()`), control characters, and no fence
# telling the model which part of its input the customer wrote. The system
# prompts asked the model to treat values as data; a sentence is a request, not
# a bound. These are the bound, tighter than ingest's on purpose, and they sit
# here because this is the one function every provider path passes through —
# including the direct callers (tests, replay, anything that never went through
# /v1/logs), for which this is the only bound there is.
#
# Product facts, not tuning knobs: an evaluator reads at most this much of any
# one customer string, and at most this many items of any one list or dict.
JUDGE_META_MAX_STR = 128
JUDGE_META_MAX_ITEMS = 16
# `pii_signals` alone is capped at ingest's own list bound instead. The SDK
# emits `sorted(set(labels))` and can produce up to 29 distinct labels
# (sdk/src/foxy_audit/pii.py); the deterministic engine reads all of them, and
# a judge that saw only the alphabetically-first 16 would grade a different
# event from the one the rules graded. 64 rather than an exemption: it is the
# most any list can be over the wire (schemas.py), so a provider still has a
# bound, and it is more than twice what the SDK can emit.
JUDGE_META_MAX_SIGNALS = 64
# Appended to a string that was cut, so the model and a reader of the request
# body can both tell a truncated value from a short one. One code point, so a
# bounded string is at most JUDGE_META_MAX_STR + 1 long and re-bounding it is
# a no-op — the projection is applied at the worker boundary AND inside each
# provider module, and the two must agree byte for byte.
JUDGE_META_TRUNCATED = "\u2026"
# C0 controls and DEL. None of them is legitimate in an observability key, and
# they are the classic carriers of a fake turn boundary inside a JSON string.
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
# #429 · and the Unicode direction overrides: U+202A-U+202E (LRE RLE PDF LRO
# RLO) and U+2066-U+2069 (LRI RLI FSI PDI). Invisible, and they reorder how the
# text around them DISPLAYS, so a value can read one way to a person and another
# to a parser ("Trojan Source"). Every provider serialises with json.dumps'
# default ensure_ascii, so none reaches a model raw today; stripping them here
# keeps the projection itself clean whatever a future serialiser does.
_DIRECTION_OVERRIDES = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
# #431 · and the line breaks JSON does not escape as breaks, plus the zero-width space: U+0085 (NEL), U+2028
# (LINE SEPARATOR), U+2029 (PARAGRAPH SEPARATOR) and U+200B (ZERO WIDTH SPACE). A line-oriented reader treats the
# first three as new lines, and the fourth hides inside a word. They reached a model only as escaped text, which
# the corpus asserted; dropping them here keeps the projection clean whatever a future serialiser does.
_LINE_BREAKS_AND_INVISIBLES = re.compile(r"[\u0085\u2028\u2029\u200b]")
# Marks a value the bound refused; distinct from None, which is a legitimate
# value (an absent optional field) and passes through.
_DROP = object()


def _bound_scalar(value):
    """A str/int/bool/None, bounded; `_DROP` for anything else.

    `bool` is an `int` subclass, so one check covers both. Floats are dropped
    with the dicts: nothing in either allowlist is legitimately a float, and a
    value that is not what the contract names is not something to forward.
    """
    if value is None or isinstance(value, int):
        return value
    if isinstance(value, str):
        cleaned = _LINE_BREAKS_AND_INVISIBLES.sub(
            "", _DIRECTION_OVERRIDES.sub("", _CONTROL_CHARS.sub("", value)))
        if len(cleaned) > JUDGE_META_MAX_STR:
            return cleaned[:JUDGE_META_MAX_STR] + JUDGE_META_TRUNCATED
        return cleaned
    return _DROP


def _bound_value(value, max_items: int = JUDGE_META_MAX_ITEMS):
    """A scalar bounded; a list of at most `max_items` bounded scalars; or a
    dict of at most `max_items` bounded-scalar values under bounded keys, ONE
    level deep. An item or member that is not a scalar is dropped from its
    container; any other shape drops the whole value.

    The dict shape is allowed as a SHAPE rather than as a `client_seq_gap`
    special case, and `client_seq_gap` is why it is allowed at all: the backend
    stamps it as `{"expected": int, "received": int}` (routers/logs.py), it is
    in SAFE_EVENT_METADATA, and every provider's prompt tells the model to weigh
    sequence gaps — round 1 of #366 dropped every dict and with it the one
    signal the pipeline itself produces. Naming the key here would silently drop
    the next dict the backend stamps; naming the shape keeps it bounded exactly
    as a list is (same item cap, same scalar bound, no nesting) whichever key
    carries it. (Since #393 that one dict is then reduced to its delta by
    `_project_seq_gap`, because `received` is the client's sequence number.)
    """
    if isinstance(value, list):
        bounded = (_bound_scalar(item) for item in value[:max_items])
        return [item for item in bounded if item is not _DROP]
    if isinstance(value, dict):
        out = {}
        for key, member in list(value.items())[:max_items]:
            bounded_key = _bound_scalar(key)
            bounded_member = _bound_scalar(member)
            if bounded_key is not _DROP and bounded_member is not _DROP:
                out[bounded_key] = bounded_member
        return out
    return _bound_scalar(value)


#: The one key whose item cap differs — see JUDGE_META_MAX_SIGNALS.
_ITEM_CAPS = {"pii_signals": JUDGE_META_MAX_SIGNALS}


def _bounded(pairs) -> dict:
    """The (key, value) pairs with every value bounded and the refused ones gone."""
    out = {}
    for key, value in pairs:
        bounded = _bound_value(value, _ITEM_CAPS.get(key, JUDGE_META_MAX_ITEMS))
        if bounded is not _DROP:
            out[key] = bounded
    return out


#: The `event_metadata` keys that describe the SDK rather than the interaction: a row carrying nothing else projects
#: as a row without metadata (#477's key id; L56's egress marks).
SDK_ONLY_METADATA = frozenset({"commitment_key_id", *EGRESS_KEYS})


def content_blind_meta(meta: dict) -> dict:
    """Project metadata so accidental future fields cannot leak raw content.

    An ALLOWLIST rather than a denylist, and that is the whole point: a key
    added to the wire contract later is excluded until someone names it here,
    so widening ingest can never silently widen what reaches a provider.

    Since #366 it is also the BOUND: every value that survives the allowlist —
    the top-level strings and `pii_signals` as much as `event_metadata` — is
    cut to JUDGE_META_MAX_STR characters (marked with JUDGE_META_TRUNCATED),
    stripped of control characters and (#429) Unicode direction overrides,
    lists to their first JUDGE_META_MAX_ITEMS
    items (`pii_signals`: JUDGE_META_MAX_SIGNALS), a one-level dict to that many
    bounded-scalar members, and anything else — a float, a deeper nesting — is
    dropped. Tighter than ingest's 256-character / 64-item bound by design, and
    the ONLY bound for a caller that never went through ingest. Idempotent, so
    the worker's projection at the boundary and a provider module's
    belt-and-braces re-projection produce identical bytes.
    """
    # #393 · the five signals a judge grades on, and nothing that names the
    # event, the client or the interaction: `prompt_hash` / `response_hash`
    # (the commitments — a grader cannot invert them and does not need them;
    # a repeated pair across events is something only the ledger can see),
    # `event_id`, `client_id` and `client_seq` (the customer's own identifiers
    # and the ledger's sequence) left this tuple with the event_metadata ids
    # above. `dataset/build_dataset.py` reads this tuple out of the compiled
    # function, so its shape — one tuple of strings, `policy_tag` among them —
    # is part of the contract.
    safe_keys = (
        "token_count", "policy_tag", "pii_signals", "event_type",
        "commitment_alg",
    )
    projected = _bounded((key, meta[key]) for key in safe_keys if key in meta)
    event_metadata = meta.get("event_metadata")
    # #477 (L40) · the commitment key id names a KEY and says nothing about the
    # interaction, so the judge never sees it, and a keyed clean row (whose
    # only metadata it is) projects exactly as a row without metadata did. A
    # verdict cannot move because an SDK started naming its key.
    # L56 · the SDK's egress marks describe its check of the record, as the key
    # id describes its key: never shown (they are off SAFE_EVENT_METADATA), and
    # a clean 1.21.0 row, whose only metadata they and the key id are, projects
    # as a row without metadata, so a verdict cannot move because an SDK started
    # saying it checked. L57's check 12 reads this projection.
    if isinstance(event_metadata, dict) and event_metadata and set(event_metadata) <= SDK_ONLY_METADATA:
        event_metadata = None
    if isinstance(event_metadata, dict):
        projected["event_metadata"] = _bounded(
            (key, event_metadata[key])
            for key in SAFE_EVENT_METADATA
            if key in event_metadata
        )
        _project_seq_gap(projected["event_metadata"])
    return projected


def content_blind_keys() -> tuple[str, ...]:
    """L62 · `content_blind_meta`'s own `safe_keys`, read out of its compiled code as `dataset/build_dataset.py`'s
    `_allowlist_from` reads it (the tuple holding `policy_tag`), so the tuple stays one local constant where it is.
    Check 12 holds every handed top-level key to it; a test holds the two reads equal."""
    for const in content_blind_meta.__code__.co_consts:
        if isinstance(const, tuple) and "policy_tag" in const:
            return const
    raise RuntimeError("content_blind_meta no longer keeps safe_keys as one constant tuple")


def _project_seq_gap(event_metadata: dict) -> None:
    """`client_seq_gap` leaves as the DELTA, never the positions (#393 rework).

    Ingest stamps `{"expected": n, "received": m}` (routers/logs.py) and
    `received` IS the client's `client_seq` — so a projection that carried the
    dict verbatim handed every judge the one number the top level had just
    dropped, on every gap event. The signal a grader can use is the size of
    the gap: `received - expected`, positive for skipped positions, negative
    for a replay or a reorder. The stored, chained row keeps both positions;
    only the wire is narrowed. Idempotent — an int passes through untouched,
    which is what the worker's projection and each provider's re-projection
    rely on. A gap of any other shape is dropped rather than guessed at.
    """
    gap = event_metadata.get("client_seq_gap", _DROP)
    if gap is _DROP or isinstance(gap, int):
        return
    expected = gap.get("expected") if isinstance(gap, dict) else None
    received = gap.get("received") if isinstance(gap, dict) else None
    if (isinstance(expected, int) and isinstance(received, int)
            and not isinstance(expected, bool) and not isinstance(received, bool)):
        event_metadata["client_seq_gap"] = received - expected
    else:
        del event_metadata["client_seq_gap"]


def _quarantine(problems: list[str], source: Verdict | None = None) -> Verdict:
    """An honest 'we could not determine this' — never a clean pass, never a breach."""
    return Verdict(
        policy_breach=False,
        reason="evaluator_unknown:" + ",".join(problems),
        risk_score=0,
        decision="unknown",
        rules=[],
        # Keep the provenance of the answer being thrown away. A model that keeps
        # returning unusable verdicts is exactly what an operator needs to see, and
        # that is unreadable once the only record says "unknown" with no author.
        judge_provider=source.judge_provider if source else None,
        judge_model=source.judge_model if source else None,
        # #228 · NOTHING graded this row. A model answered and was REFUSED, so
        # its answer is not a grade — but this is a different kind of event from
        # "the rules engine graded it", and a different kind again from "no
        # evaluator ran": here one was reached and BILLED, and it misbehaved.
        # The three stay separable — graded_by distinguishes rules from the two
        # non-grades, and `reason` (evaluator_unknown: vs evaluator_unavailable:)
        # plus the judge_provider kept two lines above distinguishes those two
        # from each other. A model returning unusable verdicts is precisely what
        # an operator needs to see, and it must never look like a deployment
        # that simply has no key.
        graded_by="none",
        # Deliberately NOT set: the evaluator was available. It answered.
        evaluator_unavailable_reason=None,
    )


def validate(verdict: Verdict) -> Verdict:
    """Gate an AI-judge verdict before it is persisted as audit evidence.

    An evaluator can hallucinate a self-contradictory or empty answer. Rather than
    launder that into a confident clean/breach grade, quarantine it as
    evaluator_unknown — an honest non-pass state that keeps the audit report from
    trusting a bad verdict. A verdict that is already OUR OWN honest unknown (an
    unavailable evaluator, an earlier quarantine) is returned untouched so the
    worker's deterministic fallback still applies; an unknown the MODEL authored
    is quarantined like any other unusable answer (#231 round 3).
    """
    if verdict.decision == "unknown":
        # ⚠ ONLY OUR OWN UNKNOWNS PASS (#231 round 3). `_fallback` and
        # `_quarantine` stamp graded_by="none"; a provider success path stamps
        # "ai" and — gemini.py and qwen_judge.py — passes the MODEL'S decision
        # string through verbatim, which the Verdict regex admits. So a model
        # (or an injected value steering it) could answer
        # {"policy_breach": false, "decision": "unknown", "reason": "..."} on an
        # event whose own pii_signals say breach, slip past this early return,
        # miss the rules floor (`unknown` is not on the ladder) and be stored
        # graded_by="ai", policy_breach=False, no rule, no notice: the third
        # shape of the same evasion. The OpenAI schema is an enum and cannot
        # say it; the other two can.
        #
        # Keyed on graded_by, not on the reason prefix: `reason` is the model's
        # text and could carry "evaluator_unavailable:" itself; graded_by is
        # stamped by the provider module after the answer is parsed. A
        # model-authored unknown is quarantined like any other unusable answer,
        # so the record says why (`evaluator_unknown:decision_unknown_from_model`),
        # keeps the provider that returned it, and — because it is now an
        # `evaluator_unknown:` verdict — meets `apply_rules_floor`'s quarantine
        # branch on an event the engine can grade.
        #
        # ⚠ ONLY THE false+unknown SHAPE (round 4). {"policy_breach": true,
        # "decision": "unknown"} is a model FLAGGING a concern it could not
        # classify: the flag is a finding, the worker fires the breach notice
        # on it, and the Passport counts that row in both tallies, once
        # (passport.py, "a judge that flags a concern AND reports it could not
        # settle the question"). `_quarantine` forces policy_breach=False, so
        # quarantining that shape silenced a breach the model itself raised.
        # It keeps its flag and its prior storage.
        if verdict.graded_by == "ai" and not verdict.policy_breach:
            log.warning("quarantining judge verdict as evaluator_unknown: "
                        "['decision_unknown_from_model']")
            return _quarantine(["decision_unknown_from_model"], verdict)
        return verdict

    problems: list[str] = []
    if verdict.decision not in _JUDGE_DECISIONS:
        problems.append("decision_out_of_schema")
    if verdict.policy_breach and verdict.decision == "clean":
        problems.append("breach_flag_with_clean_decision")
    if not verdict.policy_breach and verdict.decision == "breach":
        problems.append("clean_flag_with_breach_decision")
    # Q2a · the same contradiction, one rung down the ladder. A judge that sets
    # the breach flag AND asks for a human has said two different things: the
    # flag is a finding, the decision is a request to look. Neither half can be
    # trusted over the other, so the pair is quarantined rather than resolved —
    # and resolving it silently is what would put a breach in the ledger under a
    # decision that never called it one.
    if verdict.policy_breach and verdict.decision == "human_review":
        problems.append("breach_flag_with_human_review_decision")
    if len((verdict.reason or "").strip()) < _MIN_REASON_LEN:
        problems.append("empty_or_low_confidence_reason")

    if problems:
        log.warning("quarantining judge verdict as evaluator_unknown: %s", problems)
        return _quarantine(problems, verdict)
    return verdict


def _decision(verdict: Verdict) -> str:
    # Treat a contradictory clean/policy_breach response conservatively.
    if verdict.decision == "clean" and verdict.policy_breach:
        return "breach"
    return verdict.decision


def combine(first: Verdict, second: Verdict) -> Verdict:
    """Merge two provider results; the strongest known outcome wins.

    `breach > human_review > clean` (:data:`_DECISION_RANK`), and `unknown` is
    still not a grade — it is filtered out before anything is ranked, so a
    single judge answering `unknown` beside one answering `clean` merges to
    `clean` exactly as it did before Q2a.

    ⚠ ONE SURVIVOR IS NOT A MERGE (#229). With one judge unavailable, the other's
    verdict is returned as itself and `validate` sees it RAW — so a lone
    contradictory answer (`decision: clean, policy_breach: true`) beside an
    outage is quarantined as evaluator_unknown, where this function used to
    read it conservatively as breach and merge it. INTENDED (MAIN, 2026-09-20):
    1-of-2 now behaves exactly like the single-provider path, and the rules
    floor still meets the quarantine (#231). Two surviving judges still merge
    a contradictory answer to breach, because `_decision` ranks it so.
    """
    results = [(first, _decision(first)), (second, _decision(second))]
    known = [(verdict, decision) for verdict, decision in results
             if decision in _DECISION_RANK]
    if not known:
        return first
    if len(known) == 1:
        # #229 · one judge answered; its verdict IS the grade, and it already
        # names its own provider and model. A `multi_judge_` label here would
        # claim a second model that never graded — the reason string is audit
        # evidence, and "unknown is never clean" is about the unknown, not
        # about how many judges the surviving clean gets credited to.
        return known[0][0]

    # The strongest answer any judge gave, by the ladder. NOT `any(... ==
    # "breach")`: that shape only has room for two outcomes, and it is what
    # would have silently dropped a human_review beside a clean.
    decision = max((d for _, d in known), key=_DECISION_RANK.__getitem__)
    breach = decision == "breach"
    rules: list[str] = []
    for verdict, _ in known:
        for rule in verdict.rules:
            if rule not in rules:
                rules.append(rule)
    reasons = [_unprefixed(verdict.reason) for verdict, _ in known if verdict.reason]
    prefix = _MERGE_PREFIX[decision]
    return Verdict(
        # ⚠ TRACKS `decision`, so it is False for a human_review merge. A
        # request to look at something is not a finding, and `validate` would
        # refuse the pair anyway.
        policy_breach=breach,
        reason=f"{prefix}: " + "; ".join(reasons),
        risk_score=max(verdict.risk_score for verdict, _ in known),
        decision=decision,
        rules=rules,
        # Credit every model that contributed, in the same order `reason` merges
        # them. Only the KNOWN verdicts are named: a provider that fell over did
        # not grade this event and must not appear to have.
        judge_provider=_join(verdict.judge_provider for verdict, _ in known),
        judge_model=_join(verdict.judge_model for verdict, _ in known),
        # #228 · reached only when `known` is non-empty — i.e. at least one model
        # returned a usable clean/breach — so this merge IS an AI grade. The
        # early return above hands back `first` verbatim when no model answered,
        # which carries that verdict's own graded_by="none" and its unavailable
        # reason, so a double outage is not laundered into a grade here.
        graded_by="ai",
    )


def apply_rules_floor(ai: Verdict, rules: Verdict) -> Verdict:
    """#231 · the deterministic metadata rules are a FLOOR under the AI grade.

    `event_metadata` values reach the judge as free strings, defended only by a
    system instruction, so a successful injection ends in a SCHEMA-VALID
    `{"policy_breach": false, "decision": "clean"}` that `validate` has no
    reason to refuse. Before this the worker ran `policy_engine.evaluate` ONLY
    when the judge was unavailable, so that clean was persisted unopposed on an
    event whose own `pii_signals` said breach. Now the engine runs beside every
    judge answer and the MORE SEVERE of the two is what the ledger keeps.

    The engine can only RAISE a grade, never lower one: a rules `clean` says
    nothing about content and returns `ai` untouched, and a judge `breach` is
    already the top of the ladder. An UNREACHABLE judge (`evaluator_unavailable:`)
    is left alone here — the worker substitutes the engine's grade itself (#228).

    ⚠ A QUARANTINED ANSWER IS NOT A SHIELD (round 2). `validate` refuses a
    contradictory answer (`policy_breach: true, decision: clean`) as
    `evaluator_unknown:`, and round 1 left every `unknown` alone — so a judge
    that answered incoherently on an event whose own pii_signals say breach was
    stored as an honest unknown, unopposed: the same #231 evasion by another
    shape. A rules breach over a quarantined answer is now stored exactly like
    the evaluator-unavailable path — the engine's verdict, `graded_by="rules"`
    — with the quarantine preserved in `reason` and the provider that returned
    the refused answer kept, as `_quarantine` keeps it. A quarantined answer
    with no rule match stays the honest unknown #228 made it.

    ⚠ THE ROW STAYS AN AI-GRADED ROW. A model was called and billed for it,
    and three consumers read `graded_by` as exactly that question — the
    Passport's "What graded these events" (regulator-facing), `/v1/stats`
    `ai_graded`/`rules_graded`, and the dashboard chip — so stamping the
    override "rules" handed a BYOK tenant a PDF saying no AI graded anything
    (round 2). The override lives where a reader looks for WHY a row is a
    breach: `reason` starts `metadata_rules_override:` and names both halves,
    and `rules` is the model's cited rule ids followed by the engine's, deduped
    in that order exactly as `combine` merges two judges — a human_review that
    cited rules does not lose them because the engine outranked it.
    `judge_provider`/`judge_model` are the model's, as on any AI row.

    ⚠ AN OVERRIDDEN ESCALATION IS A BREACH, NOT A REVIEW (round 4, MAIN's
    decision). A human_review the engine outranks does NOT enter the review
    worklist: the worker queues a review off `decision == "human_review"`, and
    this returns `breach`, so the breach notice fires instead. The same as
    `combine`'s ladder — an escalation beside a breach is a breach and must
    not also queue a review. Pinned by
    test_an_escalation_overridden_by_a_rules_breach_is_a_breach_and_not_a_review.
    """
    if not rules.policy_breach:
        return ai
    if ai.decision == "unknown" and ai.reason.startswith("evaluator_unknown:"):
        return rules.model_copy(update={
            "reason": (f"metadata_rules_override: {rules.reason}; "
                       f"judge answer quarantined: {ai.reason}"),
            "risk_score": max(ai.risk_score, rules.risk_score),
            "judge_provider": ai.judge_provider,
            "judge_model": ai.judge_model,
        })
    if ai.decision not in _DECISION_RANK:
        return ai
    if _DECISION_RANK[ai.decision] >= _DECISION_RANK["breach"]:
        return ai
    return ai.model_copy(update={
        "policy_breach": True,
        "decision": "breach",
        "reason": (f"metadata_rules_override: {rules.reason}; "
                   f"judge answered {ai.decision}: {ai.reason}"),
        "risk_score": max(ai.risk_score, rules.risk_score),
        "rules": [*ai.rules, *(r for r in rules.rules if r not in ai.rules)],
    })


def _join(values) -> str | None:
    """Comma-join the models that answered; None when none of them did."""
    present = [value for value in values if value]
    return ",".join(present) if present else None
