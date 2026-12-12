"""Pydantic request/response models.

Note: org_id is intentionally NOT in LogIngest — it is derived server-side from
the Bearer API key, so a client can never spoof another tenant's id.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

# The typed spelling of a policy tag, and nothing else.
#
# DELIBERATELY NARROWER THAN `agent`, which admits dot, colon and slash: those
# are the punctuation of paths, URIs and namespaced identifiers — the shapes
# real-world content travels in — and none of them can survive the fold below
# anyway, so admitting them would only widen what a rejection message has to
# quote. What is left is what a human actually types as a TAG: any case, and
# the three separators they reach for.
#
# NO ANCHORS, AND MATCHED WITH fullmatch. In Python re, "$" also matches
# just before a TRAILING NEWLINE, so an anchored pattern accepted
# "hipaa" + newline — and the .strip() below then folded that to a clean
# "hipaa" which equalled policy_tag. A log-injection carrier would have
# chained. pydantic Field(pattern=...) does NOT share this: it compiles
# with the Rust engine, where "$" is end of input, so policy_tag itself
# was never exposed (checked). Caught by the charset test, not by review.
_RAW_TAG_PATTERN = re.compile(r"[A-Za-z0-9 _-]{1,64}")
#: #477 · `event_metadata["commitment_key_id"]`: the SDK's `hashing.commitment_key_id`.
_KEY_ID_PATTERN = re.compile(r"[0-9a-f]{16}")
# One separator in, one underscore out. NOT a run-collapsing `+`: policy_tag
# permits a doubled underscore, so collapsing runs would reject a raw tag that
# is character-for-character identical to the canonical one.
_RAW_TAG_SEPARATORS = re.compile(r"[ -]")


def canonical_policy_tag(raw: str) -> str:
    """Fold a typed tag into the spelling `policy_tag` is charset-locked to."""
    return _RAW_TAG_SEPARATORS.sub("_", raw.strip().lower())


#: Every commitment algorithm an SDK has ever emitted, and so every one a
#: verifier can recompute: the pre-1.7 plain digest, the customer-keyed HMAC,
#: and the per-event salted HMAC (sdk client.py sets exactly these three). A
#: new algorithm is added HERE first, then shipped in an SDK - never the other
#: way round; see LogIngest._commitment_alg_is_one_we_can_verify.
COMMITMENT_ALGS = frozenset({"sha256-legacy", "hmac-sha256", "hmac-sha256-salted"})
#: L56 · the SDK's egress marks, the one list (rework 1, R8): the allowlist below, `routers/logs.py`'s resend rule
#: and `judge.SDK_ONLY_METADATA` read it. The SDK's `dispatch.EGRESS_KEYS` is the same three, held so by a test.
EGRESS_KEYS = ("egress_checked", "egress_stopped", "guard_mode")
#: L56 · the SDK's egress marks' values (LogIngest._egress_marks_are_bounded).
EGRESS_CHECKED = frozenset({"compared", "nothing_to_compare"})
EGRESS_STOPPED_MAX = 2 ** 31 - 1
GUARD_MODES = frozenset({"observe", "block", "redact"})


class LogIngest(BaseModel):
    prompt_hash: str = Field(min_length=64, max_length=64)
    response_hash: str = Field(min_length=64, max_length=64)
    token_count: int = Field(ge=0, le=10_000_000)
    policy_tag: str = Field(pattern=r"^[a-z0-9_]{1,32}$")
    pii_signals: list[str] | None = None
    # which model produced it (6B); charset-locked (like policy_tag) so it's safe
    # to render raw and can't smuggle HTML/delimiters into the chain blob.
    # iris-b11 (#461 follow-up) · and `( )` and `+`, so a natural name such as "gpt-4o (Azure)" is taken: the SDK
    # refuses at startup what this refuses, and a name like that stopped an app. Still nothing that is markup or a
    # delimiter. The SDK's `client._AGENT_RE` is this, held to it by tests/test_sdk_bounds_meet_log_ingest.py.
    agent: str | None = Field(default=None, max_length=128,
                              pattern=r"^[A-Za-z0-9_.\-: /()+]{1,128}$")
    event_id: uuid.UUID | None = None
    client_id: str | None = Field(default=None, max_length=128,
                                  pattern=r"^[A-Za-z0-9_.:-]{1,128}$")
    client_seq: int | None = Field(default=None, ge=1)
    event_type: str = Field(default="interaction", pattern=r"^[a-z0-9_]{1,32}$")
    commitment_alg: str = Field(default="sha256-legacy", pattern=r"^[a-z0-9-]{1,32}$")
    event_metadata: dict[str, Any] | None = None
    occurred_at: datetime | None = None

    @field_validator("commitment_alg")
    @classmethod
    def _commitment_alg_is_one_we_can_verify(cls, v: str) -> str:
        """The closed set, not just the charset (#62).

        The value is hashed into the chain, so a name nobody can interpret is
        permanent and evident rather than forgeable; the harm is a verifier told
        to trust a row whose commitment it cannot recompute. Refused at ingest,
        as an unknown event_metadata key is: the wire contract's rule is that
        the backend learns a value BEFORE any SDK sends it, and a 422 here is
        the same loud, per-batch signal that rule already relies on. The
        alternative - store and flag - would put an uninterpretable row into a
        chain forever to spare a deploy-order mistake a 422 reports in seconds.
        The Field pattern above stays: it is what keeps a rejected value out of
        the 422 body (test_validation_error_redaction).
        """
        if v not in COMMITMENT_ALGS:
            raise ValueError("commitment_alg is not an algorithm this backend can verify")
        return v

    @field_validator("occurred_at")
    @classmethod
    def _occurred_at_names_an_instant(cls, value):
        """A naive `occurred_at` is read as UTC, and that is now the contract.

        ⚠ WITHOUT THIS, CHAIN V5 WOULD BE CORRECT AND STILL NOT HOLD. V5 folds
        this field as the UTC instant it names — but a naive datetime names no
        instant, and psycopg hands it to a `timestamptz` column for PostgreSQL
        to interpret in the SESSION's `TimeZone`. So the moment hashed at ingest
        and the moment stored would be different moments, and the row could
        never verify again on a server whose zone is not UTC. Attaching UTC here
        makes the two agree by construction rather than by deployment.

        It also settles the idempotency comparison in `routers/logs.py`, which
        pits this value against the aware one the database returns: a naive
        datetime compares unequal to every aware one, so an honest retry of a
        naive-timestamped event used to be rejected as a 409 conflict.

        An offset-bearing value is left exactly as sent — it already names an
        instant, and V5 renders it in UTC when it folds it. (#272)
        """
        if value is not None and value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value

    @field_validator("event_metadata")
    @classmethod
    def _metadata_is_content_blind(cls, value):
        if value is None:
            return value
        allowed = {"request_id", "trace_id", "session_id", "provider", "model",
                   "id", "usage", "choice_count", "tool_names", "retrieval_refs",
                   "client_seq_gap",
                   # Host-side enforcement labels (blocked/redacted events). These
                   # are content-blind: an allowed|blocked|redacted decision, a short
                   # blocked_reason label, and the list of policy rule ids that fired.
                   "decision", "blocked_reason", "policy_rules",
                   # Ruleset provenance (SDK >= 1.7.0), sent only alongside
                   # policy_rules. Two short strings naming WHICH FROZEN RULE
                   # DEFINITIONS produced those ids, so an auditor can establish
                   # what `injection.ignore_previous` meant on the day it matched
                   # rather than taking our word for it. Content-blind by
                   # construction: the hash is over the SDK's own rule
                   # definitions and never over anything derived from a prompt.
                   #
                   # THIS LINE MUST BE DEPLOYED BEFORE ANY SDK SENDS IT. The
                   # validator rejects the whole REQUEST — `payload: List[LogIngest]`
                   # is validated as one unit — so an upgraded SDK talking to a
                   # backend without it loses the ENTIRE BATCH to a 422, on
                   # exactly the guarded events that matter most. The SDK
                   # degrades on its side as well (it retries once without these
                   # keys and records that it did), but that is a safety net for
                   # self-hosted and lagging deployments, not a licence to ship
                   # the two halves in the wrong order.
                   "ruleset_version", "ruleset_hash",
                   # The policy tag AS THE CALLER TYPED IT (SDK >= 1.13.0),
                   # sent only when normalisation changed it. `policy_tag`
                   # above is charset-locked to ^[a-z0-9_]{1,32}$, so
                   # `policy="HIPAA"` cannot travel as itself: the SDK folds
                   # it to the canonical tag and preserves the typed form
                   # here, so an auditor can see that the `hipaa` rules ran
                   # because a developer wrote `HIPAA`. Before this key the
                   # miscased call was chained as `default` and the typed
                   # form was lost.
                   #
                   # "Content-blind by construction" was doing too much work
                   # here on its own: it IS a decorator argument rather than
                   # anything derived from a prompt, but `policy=` takes any
                   # runtime string, and the 256-char cap this comment used to
                   # lean on bounds a LENGTH, not a vocabulary. What bounds it
                   # is _typed_tag_is_bounded_and_is_the_same_tag below: a tag
                   # charset, and the fold back to this row's own policy_tag.
                   #
                   # SAME DEPLOY ORDER AS THE TWO KEYS ABOVE, for the same
                   # reason: the whole REQUEST is rejected, so an SDK sending
                   # this to a backend without it loses the entire batch.
                   "policy_tag_raw",
                   # WHICH of the customer's declared AI systems produced this
                   # event (R2) — the id of an `ai_systems` row an admin
                   # registered through POST /v1/systems. Optional at every
                   # layer: an event that omits it is byte-for-byte the event
                   # this backend accepted yesterday.
                   #
                   # Content-blind, and for a stronger reason than any key
                   # above: it is not derived from the interaction at all. It
                   # names a DECLARATION the customer already made to us about
                   # their own estate, so it puts nothing in the ledger that the
                   # ledger could not already join to.
                   #
                   # ⚠ SHAPE HERE, OWNERSHIP IN routers/logs.py. This validator
                   # has no database, so all it can say is "that is the spelling
                   # of an id". Whether the id names a LIVE system belonging to
                   # THIS org is decided at ingest, where the org is known —
                   # `_validate_system_attributions`. Both refusals answer with
                   # the phrase below, for the reason the phrase exists.
                   #
                   # SAME DEPLOY ORDER AS THE THREE KEYS ABOVE, for the same
                   # reason: the whole REQUEST is rejected, so an SDK sending
                   # this to a backend without it loses the entire batch. R2
                   # deploys before R3 ships, and that is not negotiable.
                   #
                   # ⚠ AND THIS LIST ONLY EVER GROWS. The SDK's degrade ladder
                   # (dispatch._DEGRADE_LADDER) escalates one rung at a time on
                   # the assumption that the key sets a backend can refuse are
                   # NESTED — true only because a key is never taken away, so a
                   # backend that knows `system_id` necessarily knows the three
                   # above it. Adding a key keeps that true; removing one breaks
                   # a live SDK's retry logic, not just this contract.
                   "system_id",
                   # #477 (L40, SDK >= 1.20.0) · WHICH KEY made the row's
                   # commitments: 16 hex characters of an HMAC of a fixed label
                   # under the customer's commitment key, never the key and
                   # never anything of the interaction. On every keyed row, so
                   # `foxy explain` picks the key by it. The shape is held by
                   # _commitment_key_id_is_a_key_id below. Same deploy order
                   # again; the SDK strips it as its newest rung when refused.
                   "commitment_key_id",
                   # L56 (SDK >= 1.21.0) · THE SDK'S EGRESS MARKS: that it
                   # checked the record against the prompt and the response
                   # before sending it, how many records it stopped since its
                   # last record sent, and the mode a decorated call ran under
                   # (f5-live-proof.md, Amendment 6, A4). Closed values, held by
                   # _egress_marks_are_bounded below. Same deploy order (D2);
                   # the SDK strips all three as its newest rung when refused.
                   # They are `EGRESS_KEYS` (rework 1, R8), unpacked here so the
                   # allowlist stays one set literal for the readers that parse it
                   # (the compliance collector, the SDK's ladder guard, the bounds
                   # test), each of which expands this one name.
                   *EGRESS_KEYS}
        unknown = set(value) - allowed
        if unknown:
            raise ValueError("event_metadata contains unsupported fields")
        for key, item in value.items():
            values = item if isinstance(item, list) else [item]
            if len(values) > 64 or any(len(str(v)) > 256 for v in values):
                raise ValueError(f"event_metadata.{key} is too large")
        return value

    @model_validator(mode="after")
    def _typed_tag_is_bounded_and_is_the_same_tag(self):
        """`policy_tag_raw` carries a SPELLING, never information of its own.

        Two rules, and the ledger needs both. `policy_tag` and `agent` — the
        only other caller-chosen fields — are pattern-locked; this key was 256
        characters of anything, persisted and CHAIN-BOUND, so
        `policy=f"hipaa-{mrn}"` wrote a patient identifier into a hash chain
        that by design cannot be edited afterwards. Rejecting at ingest is the
        only place it can be stopped: after the append there is no fix, only a
        disclosure.

        The equality is the part that actually bounds it. A charset alone still
        admits `hipaa-MRN-4417829`; requiring the fold to equal the canonical
        tag means the raw form can differ from `policy_tag` ONLY in case and in
        which separator was typed. It therefore carries no information the
        chain does not already hold — which is what "bounded metadata" has to
        mean if the phrase is doing any work.

        Second rule, second failure it closes: nothing checked that the typed
        tag was a spelling of THIS row's tag. `policy_tag="hipaa"` with
        `policy_tag_raw="PCI"` ingested and chained happily, and — because the
        duplicate-content comparison in logs.py pops this key — a resend
        carrying an entirely different typed tag was a 202 duplicate rather
        than a 409. That comparison's comment claims only two SPELLINGS of one
        canonical tag can compare equal. This validator is what makes the claim
        true; without it, it was merely a hope.

        A tag that cannot satisfy this is refused rather than trimmed: silently
        storing something other than what the caller typed would put a
        fabricated spelling in the evidence.

        BOTH MESSAGES BEGIN WITH THE PHRASE THE SDK PROBES FOR, and that is
        load-bearing rather than cosmetic. `payload: List[LogIngest]` validates
        as ONE unit, so one bad typed tag 422s the whole request;
        dispatch._rejects_unsupported_fields matches the substring "unsupported
        fields" to decide whether to strip and retry. A message without it makes
        the probe return False, no retry fires, raise_for_status raises, and
        spool.retry re-queues the entire batch — forever. That is the evidence
        outage the pop in logs.py and the warning at client.py:1169 exist to
        prevent, arriving through the rejection door instead of the duplicate
        one.

        Reusing the existing phrase rather than minting a second one: the remedy
        is identical (drop policy_tag_raw, resend), S13 already has to put the
        key in ruleset.PROVENANCE_KEYS for the duplicate half, and a phrase only
        the backend knows would be the worst of the three options. The specific
        reason follows the colon so a human is not left guessing.
        """
        raw = (self.event_metadata or {}).get("policy_tag_raw")
        if raw is None:
            return self
        # The value is never echoed back. An error body is a place caller text
        # can escape to — logs, proxies, a dashboard toast — and this key exists
        # precisely because callers put unexpected things in it.
        if not isinstance(raw, str) or not _RAW_TAG_PATTERN.fullmatch(raw):
            raise ValueError("event_metadata contains unsupported fields: "
                             "policy_tag_raw is not a tag spelling")
        if canonical_policy_tag(raw) != self.policy_tag:
            raise ValueError("event_metadata contains unsupported fields: "
                             "policy_tag_raw is not a spelling of policy_tag")
        return self

    @model_validator(mode="after")
    def _egress_marks_are_bounded(self):
        """L56 · the SDK's egress marks carry only their closed values (Amendment 6, A4).

        `egress_checked` is `compared` or `nothing_to_compare`; `egress_stopped` a whole number from 1 to 2^31-1,
        never a boolean (JSON `true` is not a count); `guard_mode` is `observe`, `block` or `redact`. Each refusal
        begins with the phrase the SDK's degrade probe reads and names the key first after the colon
        (`dispatch._value_refused_key`), so an SDK that sent a bad value strips that rung for the batch and keeps
        it, and the value is never echoed.
        """
        meta = self.event_metadata or {}
        checked, stopped, mode = EGRESS_KEYS
        if checked in meta and not (isinstance(meta[checked], str) and meta[checked] in EGRESS_CHECKED):
            raise ValueError(f"event_metadata contains unsupported fields: {checked} is not a check result")
        if stopped in meta:
            count = meta[stopped]
            if type(count) is not int or not 1 <= count <= EGRESS_STOPPED_MAX:
                raise ValueError(f"event_metadata contains unsupported fields: {stopped} is not a count")
        if mode in meta and not (isinstance(meta[mode], str) and meta[mode] in GUARD_MODES):
            raise ValueError(f"event_metadata contains unsupported fields: {mode} is not a mode")
        return self

    @model_validator(mode="after")
    def _system_id_is_a_system_identifier(self):
        """`system_id` names a declared AI system, and spells it exactly one way.

        SHAPE ONLY. This class has no database, so all it can decide is whether
        the value is the spelling of an id; whether that id names a system that
        EXISTS, belongs to THIS org and is not RETIRED is decided in
        routers/logs.py, which has both the session and the org. The split is
        deliberate — the cheap refusal stays cheap, and the org filter stays
        next to the org.

        THE CANONICAL SPELLING, NOT MERELY "PARSES AS A UUID". `uuid.UUID` also
        accepts `{...}`, `urn:uuid:...`, and undashed or upper-case hex, so five
        different strings name one system. This value is CHAIN-BOUND — it rides
        in event_metadata, hashed since V2 — and it is what per-system reporting
        will group by, so five spellings of one id would be five chain hashes
        for one attribution and five systems on that surface.

        Refused rather than normalised, and that is the same rule
        `policy_tag_raw` is held to one validator above: silently storing
        something other than what the caller sent would put a spelling in the
        evidence that nobody typed. The caller already has the canonical form —
        it is what GET /v1/systems returned them.

        ⚠ THE VALUE IS NEVER QUOTED BACK. A rejection here is by definition a
        rejection of something that is NOT a UUID, so it can be any string the
        caller put there — the same echo `main._validation_error_handler` strips
        out of `input`, arriving through the message instead. The ownership
        refusals in routers/logs.py DO name the id, and may: by then it has
        passed this check and is provably 36 characters of hex and hyphens.

        THE PHRASE IS REUSED, for the reason the docstring above spells out at
        length — `dispatch._rejects_unsupported_fields` matches "unsupported
        fields" to decide whether to strip and retry, and a message only the
        backend knows means no retry, then `raise_for_status`, then
        `spool.retry` re-queuing the whole batch forever. The remedy is
        identical to the other rungs' (drop system_id, resend), so a second
        phrase would buy nothing and cost the spool.
        """
        # ⚠ ABSENT AND `null` ARE NOT THE SAME THING, so this asks whether the
        # KEY is there rather than whether `.get` came back None. An explicit
        # JSON null is a present key carrying a value that is not an id, and
        # reading it as "no attribution" would chain `{"system_id": null}` into
        # event_metadata: a row claiming the field while holding nothing, which
        # `_validate_system_attributions` then never looks at and per-system
        # reporting has to invent a meaning for. R1's `update_system` refuses an
        # explicit null one layer up for the same reason — Optional means
        # "omitted", and a null that is read as a default is a value nobody
        # chose. Absent is absent; anything present is judged.
        metadata = self.event_metadata or {}
        if "system_id" not in metadata:
            return self
        raw = metadata["system_id"]
        parsed = None
        if isinstance(raw, str):
            try:
                parsed = uuid.UUID(raw)
            except ValueError:
                parsed = None
        if parsed is None or str(parsed) != raw:
            raise ValueError("event_metadata contains unsupported fields: "
                             "system_id is not an AI system id")
        return self

    @model_validator(mode="after")
    def _commitment_key_id_is_a_key_id(self):
        """#477 · 16 lowercase hex characters or refused, so the key carries an
        id and nothing else. The value is never quoted back, and the message
        begins with the phrase `dispatch._value_refused_key` reads, for the
        reason `_typed_tag_is_bounded_and_is_the_same_tag` gives."""
        metadata = self.event_metadata or {}
        if "commitment_key_id" not in metadata:
            return self
        raw = metadata["commitment_key_id"]
        if not isinstance(raw, str) or not _KEY_ID_PATTERN.fullmatch(raw):
            raise ValueError("event_metadata contains unsupported fields: "
                             "commitment_key_id is not a key id")
        return self

    @field_validator("prompt_hash", "response_hash")
    @classmethod
    def _must_be_hex(cls, v: str) -> str:
        v = v.lower()
        int(v, 16)  # raises ValueError on non-hex → 422 (never a corrupt row)
        return v


class Verdict(BaseModel):
    policy_breach: bool = False
    reason: str = ""
    risk_score: int = Field(default=0, ge=0, le=100)
    # clean|breach|human_review|unknown are AI-judge outcomes;
    # blocked|redacted|response_blocked are terminal host-side enforcement
    # outcomes decided locally (nothing to grade). response_blocked is a response
    # the SDK withheld from the calling application — see
    # policy_engine.ENFORCEMENT_EVENT_TYPES for why it is not `blocked`.
    #
    # ── `human_review` (Q2a) ──────────────────────────────────────────────────
    # An AGENTIC judge asked for a human. The model was given a tool
    # (`flag_for_human_review`) and CALLED it, so this is a determination the
    # model made deliberately — not a failure, and emphatically not a pass.
    #
    # ⚠ IT IS A JUDGE OUTCOME ONLY. `policy_engine` never emits it: the
    # deterministic engine has no tool to call and no human to ask. That
    # boundary is what keeps this change off the chain — `local_verdict` is the
    # engine's output and is what `chain.verdict_hash_hex` binds, so widening
    # this vocabulary cannot alter a hash. The judge's verdict lives in the
    # unhashed `gemini_verdict` column. `verifier/foxy_verify.py` reads no
    # `decision` at all, checked at 6b145b6.
    #
    # ⚠ `policy_breach` STAYS FALSE ON A human_review VERDICT. The two fields
    # are cross-checked in `judge.validate`, and a human_review carrying the
    # breach flag would be a breach the ledger never called a breach. A judge
    # that is sure enough to set that flag should be returning `breach`.
    #
    # ⚠ ORDERING MATTERS WHEN JUDGES DISAGREE: breach > human_review > clean.
    # See `judge.combine` — a request to look at something must never be
    # laundered into a pass by a second judge that saw nothing.
    decision: str = Field(
        default="unknown",
        pattern=r"^(clean|breach|human_review|unknown|blocked|redacted|response_blocked)$")
    rules: list[str] = Field(default_factory=list)

    # P6f provenance: WHICH model produced this grade. A model id is not a secret;
    # a provider key is, and none is ever recorded here — see judge_routing.py:1-8.
    #
    # This is the right home for it because THIS verdict is not hashed chain
    # material. Since chain version 4 the line runs between two verdicts, not
    # around all of them:
    #
    #   audit_logs.local_verdict — the deterministic verdict policy_engine
    #     decides synchronously at ingest. Its digest IS bound: V4 puts
    #     `verdict_hash` in the hashed event (chain.py), so editing that verdict
    #     in the database now breaks the chain.
    #   audit_logs.gemini_verdict — this model's grade, the one carrying the
    #     provenance below. NOT bound, and cannot be: the chain hash is fixed at
    #     ingest (routers/logs.py) and this grade does not exist yet — the worker
    #     adds it asynchronously, with an UPDATE that never touches chain_hash.
    #     Binding it would mean re-hashing the row after grading, invalidating
    #     every block after it, or waiting on an LLM inside ingest.
    #
    # So the chain binds what the system DECIDED, deterministically; the AI grade
    # stays advisory metadata beside it. Note the contrast with event_metadata,
    # which has been hashed since V2 — putting the model there would have
    # invalidated every existing chain.
    #
    # Both stay None unless a model actually answered. An evaluator that never ran
    # (no key, timeout) records nothing rather than naming a model it did not call.
    # Set at the single point of truth: the judge module that made the call.
    # Multi-judge runs comma-join both fields in the same order, matching how
    # `reason` already merges (judge.combine).
    judge_provider: str | None = None
    judge_model: str | None = None

    # ── #228 · WHO produced this verdict, stated positively ───────────────────
    #
    # Before this field the record answered that question only by ABSENCE. When no
    # provider key was reachable the judges returned an `evaluator_unavailable`
    # verdict and the worker REPLACED it wholesale with the deterministic rules
    # engine, so the stored row read `decision: "clean"` under a confident reason
    # and nothing anywhere said a model had never run. The single tell was
    # `judge_provider` being null INSIDE a JSON blob — a null a reader has to know
    # to look for, and one that is equally null on a row a judge answered badly. On
    # a product whose pitch is evidence, "an AI reviewed this" has to be
    # falsifiable FROM THE RECORD, so the record now names its author, always.
    #
    # A CLOSED VOCABULARY, and every producer sets it explicitly:
    #
    #   "ai"                a model answered (the gemini/openai success paths,
    #                       and judge.combine, which merges only verdicts a model
    #                       actually returned). Usually its answer is the grade;
    #                       when the metadata rules overrule it (#231) the row is
    #                       STILL "ai" — a model was called and billed — and the
    #                       override is stated in `reason`, which then starts
    #                       metadata_rules_override:, and in `rules`
    #   "rules"             policy_engine.evaluate — the deterministic metadata
    #                       engine. What the worker substitutes when no judge could
    #                       be reached, what ingest decides synchronously, and
    #                       (#231) what overrules a QUARANTINED judge answer on an
    #                       event whose metadata matched a rule — that row keeps
    #                       judge_provider and names the quarantine in reason
    #   "host_enforcement"  policy_engine.evaluate_enforcement — the host's own
    #                       blocked/redacted labels. Not a grade of a model
    #                       response; there was no model response
    #   "none"              NOTHING graded this row. Either the evaluator never ran
    #                       (a _fallback verdict) or it answered incoherently and
    #                       judge.validate refused the answer (_quarantine). Those
    #                       two stay distinguishable from each other by `reason`
    #                       (evaluator_unavailable: vs evaluator_unknown:) and by
    #                       judge_provider, which _quarantine deliberately keeps
    #
    # ⚠ `None` MEANS "NOT RECORDED", AND IS NOT A CLAIM. Rows graded before this
    # field existed carry null, and nothing backfills them: whether a model graded
    # a historical row is not something the ledger recorded, and deriving it now
    # and writing it down would be manufacturing evidence. It would also be unsafe
    # — `local_verdict` is hashed (chain.verdict_hash_hex), so rewriting one breaks
    # its row's verdict_hash. A reader gets three states, not two: graded by X,
    # graded by nothing, and not recorded.
    graded_by: str | None = Field(
        default=None, pattern=r"^(ai|rules|host_enforcement|none)$")

    # WHY no AI grade is on this row, when that is the case — the structured
    # reason, not a prefix parsed back out of `reason`.
    #
    # judge_routing already distinguishes these (`JudgeRouting.problems`:
    # no_byok_key, byok_encryption_unavailable, byok_key_undecryptable) and the
    # provider modules add their own (no_api_key, plus the exception TYPE for a
    # timeout / quota / transport failure). All of it used to reach `_fallback`,
    # be formatted into "evaluator_unavailable:<reason>", and then be discarded
    # whole the moment the worker swapped in the rules verdict.
    #
    # It rides through that substitution now, because "graded by rules" and
    # "graded by rules BECAUSE THIS TENANT'S BYOK KEY WOULD NOT DECRYPT" are
    # different facts and only the second is actionable by the customer reading
    # their own export.
    #
    # Set ONLY on a verdict that is not an AI grade. Never contains key material:
    # every value is a fixed label or an exception class name.
    evaluator_unavailable_reason: str | None = None

    # ── #326 · WHAT FAIL-CLOSED DID TO THIS ROW, as a field consumers key on ──
    #
    # True on exactly the rows `worker._fail_closed` produced: no AI judge could
    # be reached, JUDGE_FAIL_CLOSED was on, so the deterministic rules grade
    # was kept but lifted to at least `human_review` with `policy_breach=True`
    # — the "needs a human" bit the dashboard and the Passport already count.
    # `reason` then starts `fail_closed:` for a human reading the raw JSON;
    # this boolean is what code reads. Additive: every row written before it
    # existed reads False, no migration, and the verdict is written after
    # ingest so the hash chain is untouched (foxy-extras/plans/judge-fail-closed.md).
    # Never true on a row a model graded, whatever the switch says.
    fail_closed: bool = False


class LogResponse(BaseModel):
    log_id: uuid.UUID
    seq: int
    chain_hash: str
    status: str = "pending"          # "pending" | "graded"
    verdict: Verdict | None = None


class LastAnchor(BaseModel):
    """The org's most recent public-chain anchor (Phase 3 A1), if any."""
    chain: str
    status: str
    root_hash: str
    last_seq: int
    tx_hash: str | None = None
    block_number: int | None = None
    anchored_at: str | None = None
    # True when the anchored root still matches a fresh recompute of the chain up
    # to last_seq — i.e. nothing before the anchor point was tampered with.
    matches_current_chain: bool | None = None


class VerifyCheckpoint(BaseModel):
    """L54 · the checkpoint a `/v1/verify` answer above `VERIFY_LIMIT` rows was verified from: the proof job found
    `chain_hash` at `seq` when it made it (`made_at`), in a lineage recomputed from genesis at
    `recomputed_from_genesis_at`."""
    seq: int
    chain_hash: str
    made_at: str | None = None
    recomputed_from_genesis_at: str | None = None


class VerifyResponse(BaseModel):
    ok: bool
    count: int
    first_broken_seq: int | None = None
    detail: str | None = None
    last_anchor: LastAnchor | None = None
    # L54 · present only on an answer from a checkpoint (the route excludes unset fields): this request matched the
    # stored hash at `verified_from_seq` (the checkpoint's seq) and recomputed every row after it up to
    # `verified_to_seq`. Absent, the answer is what it always was: from genesis, or the skip.
    verified_from_seq: int | None = None
    verified_to_seq: int | None = None
    checkpoint: VerifyCheckpoint | None = None


class ProofCheckEntry(BaseModel):
    """L54 · one Live proof check's latest result in `GET /v1/proof`. `evidence_hash` is SHA-256 of the canonical
    JSON of `check`, `workspace`, `result`, `ran_at`, `period_start`, `period_end` and `evidence`
    (`app.proof.evidence_hash`); times are UTC, to the second, with `Z`. A check that never ran is `not_run` with
    nulls."""
    check: str
    scope: str                       # workspace | platform
    workspace: str | None = None     # the workspace's id for a workspace check, None for a platform check
    result: str                      # pass | fail | not_run | not_configured
    ran_at: str | None = None
    period_start: str | None = None
    period_end: str | None = None
    evidence: dict | None = None
    evidence_hash: str | None = None


class ProofResponse(BaseModel):
    """L54 · `GET /v1/proof`: how many records the workspace holds, when this answer was made, and the fourteen checks
    in a fixed order (L63 added `evidence_pack`, once a day). No sentence: the words are the surfaces' (L55)."""
    records: int
    generated_at: str
    checks: list[ProofCheckEntry]


class CoverageGap(BaseModel):
    """A client-reported sequence range that was not observed by Foxy."""

    start: int
    end: int
    count: int


class CoverageClient(BaseModel):
    """Content-blind capture continuity for one SDK client identity."""

    client_id: str
    events: int
    first_client_seq: int
    last_client_seq: int
    server_seq_start: int
    server_seq_end: int
    last_seen_at: datetime | None = None
    missing_ranges: list[CoverageGap] = Field(default_factory=list)
    duplicate_client_sequences: list[int] = Field(default_factory=list)


class CoverageResponse(BaseModel):
    """Evidence coverage, not a claim that every model call was captured."""

    status: Literal["verified", "partial", "unknown"]
    scope: str
    message: str
    total_events: int
    identified_events: int
    events_without_client_identity: int
    instrumented_clients: int
    clients_with_anomalies: int
    missing_events: int
    duplicate_client_sequences: int
    chain_verified: bool | None
    chain_verification: Literal["verified", "failed", "not_checked"]
    chain_detail: str
    last_event_at: datetime | None = None
    clients: list[CoverageClient] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class LogListItem(BaseModel):
    """One row returned by GET /v1/logs."""
    id: uuid.UUID
    seq: int
    event_id: uuid.UUID | None = None
    client_id: str | None = None
    client_seq: int | None = None
    event_type: str | None = None
    commitment_alg: str | None = None
    event_metadata: dict[str, Any] | None = None
    occurred_at: datetime | None = None
    chain_version: int = 1
    prompt_hash: str
    response_hash: str
    token_count: int
    policy_tag: str
    agent: str | None = None
    pii_signals: list[str] | None = None
    chain_hash: str
    # Both carried for the same reason _EXPORT_COLS carries them: from
    # chain_version 4 `verdict_hash` is hashed material, so a row without it
    # cannot be recomputed by anything reading this route.
    verdict_hash: str | None = None
    local_verdict: dict[str, Any] | None = None
    # The stored verdict JSON, as written (schemas.Verdict's fields: decision,
    # policy_breach, reason, risk_score, rules, judge_provider, judge_model,
    # graded_by, evaluator_unavailable_reason and, since #326, fail_closed).
    # A dict rather than a typed Verdict on purpose: rows graded before a field
    # existed are returned exactly as stored, never re-shaped on the way out.
    gemini_verdict: dict[str, Any] | None = None
    grading_status: str = "pending"
    created_at: datetime

    class Config:
        from_attributes = True


class LogListResponse(BaseModel):
    items: list[LogListItem]
    total: int
    page: int
    limit: int


# ── dashboard stats (GET /v1/stats) ──
class GradingCounts(BaseModel):
    pending: int = 0
    in_progress: int = 0
    graded: int = 0
    failed: int = 0


class ActivityDay(BaseModel):
    date: str            # YYYY-MM-DD
    count: int           # the day's graded rows
    breaches: int        # of those, the ones the badges name a breach (L28 rework 1, as `StatsResponse.breaches`)
    # L33 · #619 · the rest of the day's graded rows by the badge's category (`logs._CATEGORY`), so the 7-day bar takes
    # its tone from what the badges say and a day of blocked rows is not "clean". Added fields, zero by default: a
    # reader that knows only `count` and `breaches` reads them as before. `blocked` holds a withheld response too.
    blocked: int = 0
    redacted: int = 0
    unknown: int = 0
    human_review: int = 0
    clean: int = 0


class StatsResponse(BaseModel):
    total_logged: int
    # ⚠ L28 rework 1 · CHANGED MEANING: `verdict_mix["breach"]`, the rows the badges name a breach, whatever their
    # grading. It was graded rows with `policy_breach`, which counted a graded blocked or redacted row with a breach
    # verdict that the Breach slice and the Breach filter leave out. Desktop 1.18.0 reads it.
    breaches: int
    clean_rate: float | None     # percent, 0-100; None when no determinate grades exist
    avg_token_count: float
    # THE MODELS THAT GRADED THIS ORG'S ROWS, FROM THE LEDGER (#274): the
    # distinct judge_model values over the org's AI-graded rows, " + "-joined;
    # "local-policy" when no model has graded any of them (the rules floor, or
    # nothing graded yet). Until #274 this was deployment configuration —
    # whether the platform held provider keys — and so could name a model no
    # event of the org ever reached (#228). It now comes from the same rows as
    # the two counters below.
    judge_model: str
    avg_seconds_to_verdict: float | None   # avg graded_at - created_at; None if none graded
    grading: GradingCounts
    activity_7d: list[ActivityDay]
    evaluator_unknown: int = 0
    # Q4 · rows an agentic judge ESCALATED by calling flag_for_human_review.
    #
    # ⚠ THIS FIELD EXISTS SO THE CLIENTS CAN SUBTRACT IT. Both the dashboard and
    # the desktop derive their "clean" slice by subtraction — graded minus
    # breaches, blocked, redacted and evaluator-unknown — so a graded row that is
    # none of those falls through and is counted CLEAN. Without this count an
    # escalated event would be reported to the customer as a safety result the
    # system explicitly declined to reach, which is the defect Q2a corrected in
    # `passport.compliant_events`.
    #
    # ⚠ THE TWO MORE PLACES, NAMED (they were not, and a reader had no way to
    # find them): `foxy-dashboard/foxy-audit-premium.html`'s verdict donut, and
    # `desktop/ledger_data.py`'s status strip. Both derive "clean" the same way
    # and both already subtract THIS field and `evaluator_unknown`.
    #
    # ⚠ WHICH MADE THE PASSPORT THE ODD ONE OUT UNTIL #317 (2026-09-09). Those
    # two clients had always excluded evaluator-unknown from their clean slice;
    # `passport.compliant_events` had not, while its own fine print said it did.
    # The three now agree on what is excluded — but they are still three separate
    # derivations, so a fourth category added to this schema has to be subtracted
    # in all three or it is silently reported as a pass in whichever was missed.
    #
    # Separate from `evaluator_unknown` deliberately: an unknown is an evaluator
    # that COULD NOT determine; this is one that determined a PERSON should.
    #
    # ⚠ L28 · #613 · BOTH FIELDS CHANGED MEANING: since L28 they are `verdict_mix`'s `unknown` and `human_review`,
    # one category per row in the badge order, so neither counts a row the badges name a breach or a block (they did,
    # and an unknown escalation was counted in both). Desktop 1.18.0 reads them and subtracts them from `graded`.
    human_review: int = 0
    # Host-side enforcement (prevented egress), counted separately from breaches.
    blocked: int = 0
    redacted: int = 0
    # L28 · #613 · every row in exactly one category, in the order both ledgers' badges use (`logs._CATEGORY`):
    # clean, blocked (a withheld response included), breach, redacted, pending, failed, unknown, human_review. The
    # categories sum to `total_logged`; the donuts draw it. The server always sends all eight keys, zero where none
    # (`stats` starts from every category at 0), so a workspace with no rows gets eight zeros, never `{}`.
    verdict_mix: dict[str, int] = Field(default_factory=dict)
    # A model response the SDK withheld from the calling application. Its own
    # count, not folded into `blocked`: that one means prompts stopped before
    # they reached a provider, and here the provider was called.
    response_blocked: int = 0
    # ── #228 · authorship, counted from the RECORD ───────────────────────────
    # Over graded rows, how many carry a verdict a model actually produced and
    # how many carry a deterministic one. They do not have to sum to the graded
    # count: rows graded before `graded_by` existed are in neither, because the
    # ledger does not record who graded them and a count that guessed would be
    # the defect these fields exist to end. Read them beside `grading.graded`.
    ai_graded: int = 0
    rules_graded: int = 0
    # #326 · of the rules-graded rows, how many were flagged under fail-closed
    # (`Verdict.fail_closed`). Zero on every deployment running the default.
    fail_closed: int = 0



# ── human review queue (A1 · GET /v1/reviews, POST /v1/reviews/{id}/resolve) ──

class ReviewResolveRequest(BaseModel):
    """What a human decided about an escalated verdict.

    ⚠ A REGEX-CONSTRAINED `str`, NOT an Enum AND NOT a `Literal`, matching how
    `Verdict.decision` is spelled above. The reason is the one qwen-judge.md §3.2
    gives: a `Literal` is a CLOSED set that a later phase narrows or renames at
    its peril — an existing client sending a word that has since moved gets a 500
    out of the response model rather than a 422 out of validation, and the failure
    lands on the server after the work is done. A pattern is widened by editing
    one string, and every rejection stays a 422 the client can read.
    """

    resolution: str = Field(
        pattern=r"^(confirmed_breach|cleared|policy_gap)$",
        description="confirmed_breach · cleared · policy_gap")
    # ⚠ ANNOTATION, NOT EVIDENCE. This is the only free-text field a human writes
    # anywhere near the ledger, so a reviewer can put raw prompt content in it.
    # It is capped here, it is never hashed, it is excluded from the payload of
    # the `human_review_resolved` event, and it is excluded from the Compliance
    # Passport. The structured `resolution` above is the machine-readable outcome;
    # this is a human aid beside it and is documented as customer-authored.
    note: str | None = Field(default=None, max_length=2000)


class ReviewItem(BaseModel):
    """One queued escalation, as the reviewer's queue reads it."""

    id: uuid.UUID
    # The LEDGER row's per-org sequence, not a row number in this table: it is
    # what the customer already identifies an interaction by everywhere else, and
    # it is what this endpoint pages on (see ReviewPage).
    seq: int
    status: str
    resolution: str | None
    # The judge's own words for why it wanted a person — 300 chars, bounded at
    # the tool-call parse.
    reason: str
    risk_score: int
    note: str | None
    # Enough of the interaction to act on without opening the ledger.
    policy_tag: str
    agent: str | None
    event_created_at: datetime | None
    created_at: datetime | None
    resolved_at: datetime | None
    resolved_by: str | None


class ReviewPage(BaseModel):
    """The SAME seq-cursor page block `GET /v1/logs/export` ships (#271).

    ⚠ ONE PAGING CONTRACT FOR THE PRODUCT, not one per endpoint. A client that has
    learned `after_seq` + `page.next_after_seq` + `page.complete` for the export
    reads this queue with the code it already has.

    TWO of the export's fields are deliberately ABSENT, both for the same reason:
    they describe a chain, and this endpoint returns queue entries rather than
    chain rows. `prev_chain_hash` is what seeds a recompute of the first row in a
    page; `note` is prose telling an auditor which rows a partial export does not
    prove anything about, and it names the verifier. Carrying either here would be
    a verifiability claim about an artefact that makes none — a queue page is a
    worklist, and nothing recomputes it.
    """

    from_seq: int | None
    to_seq: int | None
    complete: bool
    next_after_seq: int | None
    next: str | None
    max_rows_per_page: int


class ReviewListResponse(BaseModel):
    items: list[ReviewItem]
    page: ReviewPage
    # #428 · escalated rows ingested in the last 24 h that are on no worklist:
    # past `worker.REVIEW_QUEUE_DAILY_CAP`, or an insert that failed
    # (`review_counts.escalations_not_queued_24h` says what the window is).
    escalations_not_queued_24h: int
