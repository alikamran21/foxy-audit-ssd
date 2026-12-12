"""FoxyClient — the developer-facing decorator.

`@client.audit(policy)` wraps any function (sync or async) that calls an LLM.
After the wrapped function returns, the SDK:

  1. Creates customer-keyed HMAC-SHA-256 commitments of the prompt and response
     locally — optionally salted per event, see `sidecar.py` — then discards the
     raw text.
  2. Fires best-effort `evaluating` then `hash_ok` UDP pings to the desktop fox.
     These confirm only local hashing and queueing — not a backend verdict.
  3. Enqueues the metadata for background HTTP delivery to the backend (only
     when an API key is configured).

The wrapped function's own return value is passed through unchanged, and the
SDK's own bookkeeping can never raise into the host application.

PROMPT REDACTION FAILS CLOSED, PER FINDING
------------------------------------------
Under ``mode="redact"``, a row is stamped ``decision="redacted"`` only when the
findings that fired NO LONGER FIRE against the text that would be sent. The
redacted prompt is evaluated a second time (with the ``[REDACTED:…]`` markers
neutralised) and anything still matching means the call is BLOCKED instead, with
a ``blocked`` event_type.

The measurement is per finding, never per byte. "Did the text change?" is
satisfied by a neighbouring redaction that DID work — an SSN scrubbed beside a
Presidio-only date of birth — and the date of birth still reaches the model
under a ``redacted`` label. Findings redaction cannot act on include a Presidio
match with no regex to substitute, a match spanning a structured prompt's JSON
envelope rather than any one string leaf, and a value held in a non-string field.

The customer chose redact because they wanted that content kept away from the
model; recording an enforcement action that did not occur, in a ledger whose
whole claim is that its evidence is honest, is the one thing this must not do.
See ``policy.surviving_rules`` and the ``redact_ineffective`` branch in
:meth:`FoxyClient._evaluate_preflight`.

RESPONSE SCANNING (OWASP LLM05) — WHAT IT PROMISES, AND WHAT IT DOES NOT
-----------------------------------------------------------------------
``response_scan`` ("off" | "observe" | "block", default **observe**) inspects
what the model RETURNED. It is a separate control from ``mode``, which governs
the prompt: see ``config.DEFAULT_RESPONSE_SCAN`` for why.

* **It never rewrites a response.** There is no response-side "redact", under
  any mode, and ``mode="redact"`` scans the response exactly as ``observe``
  does. Prompt redaction changes what the MODEL sees; response redaction would
  change what the CALLER'S OWN CODE receives — their parser, their database,
  their UI — and a customer who upgrades and starts finding ``[REDACTED:ssn]``
  inside JSON they ``json.loads()`` has had their application broken by us. It
  would also be a lie for the common case: a provider response object is not a
  string, and ``policy.redact_value`` returns non-string leaves untouched, so
  "redacted" would silently mean "did nothing".
* **On a NON-streamed response, prevention is real.** The scan runs on the
  complete value before the wrapper returns it, so under
  ``response_scan="block"`` the caller never receives it.
* **On a STREAMED response, prevention is PARTIAL, and that is architectural.**
  A generator hands each chunk to the caller as it arrives; a chunk cannot be
  un-yielded. Under ``response_scan="block"`` each chunk is scanned BEFORE it is
  yielded, with a carry-over window across the boundary
  (``response_policy.StreamScanner``), and the stream is terminated at the first
  flagged chunk — so the rest never arrives, but everything already yielded has
  already been delivered. Two further bounds: a pattern whose halves land more
  than ``CARRY_CHARS`` apart is missed, and the scan adds per-chunk latency.
  Under ``observe`` a stream is scanned once, exactly, after it ends — recording
  without prevention.

  The carry window holds CONTENT, extracted by ``adapters.response_text``, not
  the serialised chunk. Carrying the serialisation put ~30 characters of
  provider envelope between two halves of a split match, and a ``<script>``
  arriving in three OpenAI chunks was delivered in full with no exception.

* **A cut stream is NOT recorded as prevented egress, in any mode.** Chunks that
  were already yielded are in the caller's application; calling that prevention
  would make the Compliance Passport attest something that did not happen. Only
  a block where NOTHING reached the caller emits
  ``event_type="response_blocked"`` (the terminal type the Passport counts). A
  stream cut after delivery is ``stream`` + ``decision="response_truncated"``
  — including under ``mode="redact"``, where borrowing the plan's ``redacted``
  type would put the row straight back into the prevented tally. The
  consequence is stated in :meth:`_emit_response_block`: such a row is not
  counted in ``redacted_events``, and the redaction stays in the evidence as its
  rule ids.

* **A shape the scanner cannot read is recorded as unread, not as clean.**
  ``response_scan.degraded`` (an envelope was scanned instead of content) and
  ``response_scan.unreadable`` (nothing was reachable) ride in ``policy_rules``
  and NOWHERE else — they never become a ``decision``, never set a
  ``blocked_reason``, and are never tallied as an enforced rule in the Passport.
  Neither ever blocks: coverage we do not have is missing evidence, not a
  finding, and "we could not read this" is not a verdict on the interaction.

* **``audit_required`` does not hide a block.** If the audit event cannot be
  durably delivered, ``FoxyResponseBlocked`` is still what is raised, carrying
  ``audit_delivery_failed=True`` — the security decision outranks the delivery
  guarantee, and a caller who set ``audit_required`` must not receive the
  response because the ledger was unreachable.

Buffering a stream to make blocking total was rejected: it would silently turn a
streaming API into a non-streaming one, which is a behaviour change nobody asked
for. Preflight blocking is a real reduction in risk, not a guarantee, and the
same is true here.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import logging
import re
import uuid

from . import (dispatch, egress, hashing, org_policy, pii, response_policy,
               ruleset, sidecar, udp)
from . import config as _config
from . import policy as policy_engine
from .adapters import response_metadata
from .config import FoxyConfig
from .spool import EventSpool

log = logging.getLogger("foxy_audit")

_POLICY_RE = re.compile(r"^[a-z0-9_]{1,32}$")
#: The ledger's charset for ``event_metadata["policy_tag_raw"]`` — the backend's
#: `schemas._RAW_TAG_PATTERN`, mirrored here so an ineligible spelling is never
#: SENT rather than 422'd. MATCHED WITH ``fullmatch``: Python's ``$`` matches
#: before a trailing newline, so ``re.match(..., "hipaa" + chr(10))`` is True and
#: ``.strip()`` then folds it to a clean tag that compares equal — a
#: log-injection carrier that would have chained.
_RAW_TAG_RE = re.compile(r"[A-Za-z0-9 _-]{1,64}")
#: The ledger's fold: ONE separator in, ONE underscore out. Not run-collapsing —
#: `policy_tag` permits a doubled underscore, so collapsing runs would reject a
#: raw tag character-for-character identical to the canonical one.
_RAW_TAG_SEPARATORS = re.compile(r"[ -]")
_MODES = ("observe", "block", "redact")

#: #461 · THE REST OF THE LEDGER'S REFUSALS, mirrored from `LogIngest` in
#: `backend/app/schemas.py` so that a value it would refuse is answered HERE.
#: The batch route validates `List[LogIngest]` as one unit, and a refusal the
#: degrade ladder has no move for re-queues the whole batch: such a row was
#: retried for ever, at most five minutes apart, taking whatever rows were due
#: beside it back with it each time. Matched with ``fullmatch``, as `_RAW_TAG_RE`
#: is. backend/tests/test_sdk_bounds_meet_log_ingest.py holds each one to the
#: backend's own.
#: iris-b11 · with `( )` and `+`, as the ledger now takes them, so "gpt-4o (Azure)" is a name, not a startup error.
_AGENT_RE = re.compile(r"[A-Za-z0-9_.\-: /()+]{1,128}")
_CLIENT_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
#: The keys `event_metadata` may carry: the ledger's allowlist, whole.
_METADATA_KEYS = frozenset({
    "request_id", "trace_id", "session_id", "provider", "model", "id", "usage",
    "choice_count", "tool_names", "retrieval_refs", "client_seq_gap", "decision",
    "blocked_reason", "policy_rules", "ruleset_version", "ruleset_hash",
    "policy_tag_raw", "system_id", "commitment_key_id",
    # L56 (1.21.0) · the egress check's marks (`dispatch.EGRESS_KEYS`), set by the SDK only.
    "egress_checked", "egress_stopped", "guard_mode"})
#: Each `event_metadata` value: at most this many items when it is a list...
_METADATA_MAX_ITEMS = 64
#: ...and at most this many characters per item, as `str()` prints it.
_METADATA_MAX_CHARS = 256
#: `token_count`'s ceiling.
_TOKEN_COUNT_MAX = 10_000_000


def _checked_system_id(value, where: str):
    """The canonical spelling of a declared AI system's id, or a ``ValueError``.

    ⚠ THE LEDGER'S RULE, NOT A REGEX OF OUR OWN. ``schemas.py`` accepts a value
    only when ``str(uuid.UUID(raw)) == raw``, so this asks the same question the
    same way rather than writing a pattern that can drift from it. ``uuid.UUID``
    also swallows ``{...}``, ``urn:uuid:...`` and undashed or upper-case hex —
    five strings naming one system — and that value is CHAIN-BOUND, so five
    spellings would be five chain hashes for one attribution.

    ⚠ IT RAISES, WHERE ``mode`` AND ``response_scan`` FALL BACK, AND THAT IS
    DECIDED RATHER THAN INCONSISTENT. Those two have a safe default to fall back
    TO: an unreadable ``mode`` becomes ``observe`` and the SDK still audits
    everything, correctly, just less strictly. There is no equivalent here.
    ``system_id`` has no default because ABSENT is a supported, first-class
    state — so a malformed one is not a weaker choice, it is a statement that
    failed to parse, and quietly dropping it produces evidence indistinguishable
    from an SDK nobody ever configured. The failure is also TOTAL and
    DETERMINISTIC: it costs every event in the process its attribution, forever,
    on a value the caller copied out of ``GET /v1/systems`` thirty seconds ago.

    ⚠ BUT ONLY FROM A **CODE** DOOR — R3b, AND THE SPLIT IS THE POINT. This
    raises for ``FoxyClient(system_id=...)``, ``@audit(system_id=...)`` and
    ``log_interaction(system_id=...)``: the person who typed the value is the
    person who sees the traceback, in development, in seconds.
    ``FOXY_SYSTEM_ID`` is NOT such a door and does not reach here as a raise —
    see :meth:`FoxyClient.__init__`. Deploy configuration is usually written by
    somebody other than the author, and raising there would make this the only
    environment variable in the package that can stop a customer's process, over
    telemetry, in a library whose standing promise is that it never breaks the
    host.

    ⚠ AND WHERE IT RAISES IS ALWAYS CONFIGURE TIME — the constructor,
    decoration, or an explicit ``log_interaction`` argument — never inside the
    wrapped call. ``log_interaction``'s promise that telemetry can never break
    the host application is about the telemetry it performs, not about an
    argument that is malformed before any of it starts; ``_validate_on_event``
    raises from the constructor for the same reason.

    An EMPTY or whitespace-only string is ``None``, not a typo: ``FOXY_SYSTEM_ID=``
    in a compose file, or an unset variable interpolated into one, is how a
    deployment spells "do not attribute". Reading that as malformed would refuse
    the customer's decision NOT to attribute, which is the opposite of the job.

    Refused rather than repaired, exactly as ``_typed_tag`` refuses a spelling
    it could have trimmed: sending an id the caller never typed would put a
    fabricated attribution in a hash chain that by design cannot be edited
    afterwards.
    """
    if value is None:
        return None
    if isinstance(value, str) and not value.strip():
        return None
    parsed = None
    if isinstance(value, str):
        try:
            parsed = uuid.UUID(value)
        except ValueError:
            parsed = None
    if parsed is None or str(parsed) != value:
        # The VALUE IS NOT ECHOED. This is local — nothing has been sent — but
        # the message can reach a log aggregator, and a caller who put something
        # unexpected in this argument is exactly who this branch catches.
        raise ValueError(
            "%s must be the id of a declared AI system, spelled exactly as "
            "GET /v1/systems returns it: 36 characters, lower-case hex with "
            "hyphens (e.g. 3f2504e0-4f89-41d3-9a0c-0305e82c3301). Braced, "
            "URN, upper-case and undashed forms are refused rather than "
            "repaired, because the value is bound into the hash chain and one "
            "system must not have five spellings. Pass no system_id to send "
            "the event unattributed." % where)
    return value


def _checked_agent(value, where: str):
    """#461 · ``agent`` as the ledger takes it, ``None`` when unset, or a ``ValueError``.

    ``agent="gpt-4o [Azure]"`` was sent as written. The ledger refuses the
    brackets, so that row, and the batch it rode in, was re-queued for ever.
    (iris-b11: both sides now take ``( )`` and ``+``, so "gpt-4o (Azure)" is a
    name; square brackets, markup and delimiters stay refused.)
    Refused rather than repaired, as :func:`_typed_tag` refuses a spelling: the
    value is folded into the hash chain, and a label the caller never typed would
    be a fabricated one. Raised only from a code door, as
    :func:`_checked_system_id` is: decoration, or an explicit
    ``log_interaction`` argument. An empty string means no agent, as it always
    has.
    """
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not _AGENT_RE.fullmatch(value):
        raise ValueError(
            "%s must be 1 to 128 characters of letters, digits, spaces and "
            "_ . - : / ( ) + (for example 'gpt-4o (Azure)'). The ledger "
            "refuses anything else, so it is refused here rather than sent." % where)
    return value


def _checked_client_id(value, where: str):
    """#461 · a ``client_id`` the ledger takes, ``None`` when unset, or a ``ValueError``.

    The same two doors as ``system_id`` (R3b): ``FoxyClient(client_id=...)``
    raises; ``FOXY_CLIENT_ID`` is answered in :meth:`FoxyClient.__init__` with
    an error in the log, and the identity the spool keeps is used instead.
    """
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not _CLIENT_ID_RE.fullmatch(value):
        raise ValueError(
            "%s must be 1 to 128 characters of letters, digits and _ . : -. "
            "The ledger refuses anything else. Pass no client_id and the SDK "
            "uses the one it keeps in the spool." % where)
    return value


def _corrected_config(cfg: FoxyConfig, system_id=None, audit_required=None) -> tuple[FoxyConfig, dict]:
    """The config a FoxyClient runs with after ``FoxyConfig.resolve``: what its environment doors set aside.

    L58 rework 1 (R6) · one function, two callers. ``FoxyClient.__init__`` logs each correction (and raises for
    the kwarg, which is never corrected here), and ``foxy inspect`` reports what a client here would run with.
    ``system_id`` and ``audit_required`` are the client's own arguments, as it was given them:

      * a FOXY_SYSTEM_ID the ledger would refuse is cleared (R3b: the variable is logged, the kwarg raises);
      * FOXY_AUDIT_REQUIRED with no API key is turned off (#462: nothing is sent, so no record could be
        confirmed). ``audit_required=True`` in code is left on, for the client to refuse.

    Returns ``(cfg, set_aside)``: each setting set aside, mapped to its reason (the ``ValueError`` for
    ``system_id``, None for ``audit_required``). Logs nothing, raises nothing, writes nothing.
    """
    set_aside: dict = {}
    if system_id is None and cfg.system_id:
        # It came from the environment: `resolve` prefers the kwarg, so a
        # kwarg of None is what makes this branch about FOXY_SYSTEM_ID.
        try:
            _checked_system_id(cfg.system_id, "FOXY_SYSTEM_ID")
        except ValueError as exc:
            set_aside["system_id"] = exc
            # Rebuilt rather than mutated: the config is frozen, and the
            # client (and `log_interaction`) reads `cfg.system_id` as the single
            # source of truth, so the bad value must not survive anywhere.
            cfg = cfg.__class__(**{**cfg.__dict__, "system_id": ""})
    if cfg.audit_required and not cfg.api_key and not audit_required:
        set_aside["audit_required"] = None
        cfg = cfg.__class__(**{**cfg.__dict__, "audit_required": False})
    return cfg, set_aside


#: Metadata keys already reported as dropped by :func:`_bounded_metadata`.
_warned_bounds: set = set()
#: L56 · fields already named by a stop of the egress check, once per field per process.
_warned_egress: set = set()
#: L56 rework 2 (R13) · a stop the spool could not count has been said, once per process.
_warned_uncounted: bool = False

#: #460 (c) · key files already reported as made, or as unusable, in this process.
_warned_key_created: set = set()
_warned_key_fallback: set = set()
#: #460 (c) · whether this process has said its commitment key is the API key.
_warned_key_equal = [False]
#: L40 rework 1 (R7) · a hand-set commitment key shorter than this is named, once per process.
STRONG_KEY_CHARS = 32
_warned_key_short = [False]


def _warn_key_is_api_key() -> None:
    """#460 (c) · one WARNING per process when the commitment key in use is the API key.

    It warns and never refuses: an app that set FOXY_COMMITMENT_KEY to its API key, or whose key file could not be
    made, keeps running, keyed as 1.17.0 keyed it. ``log.warning`` for `_reserve_provenance`'s reason.
    """
    if _warned_key_equal[0]:
        return
    _warned_key_equal[0] = True
    log.warning(
        "foxy-audit: your commitment key is your API key. Every request carries the API key to Foxy Audit, so "
        "whoever holds it can test guesses against a commitment of short or predictable text. Unset "
        "FOXY_COMMITMENT_KEY to use the key file the SDK keeps for you, or set it to a key Foxy Audit never sees. "
        "Reported once per process.")


def _judge_hand_set_key(key: str, strict: bool, required: bool) -> None:
    """L40 rework 1 (R7) · a commitment key set by hand (``commitment_key=``, FOXY_COMMITMENT_KEY)
    that a person could guess.

    Every keyed record names its key (``commitment_key_id``, #477), so whoever holds the ledger can test a
    guessed key against it; a short hand-set key was already weak against one known prompt. Shorter than
    :data:`STRONG_KEY_CHARS`: one WARNING per process; ``audit_required=True`` given in code refuses to start,
    as iris-b12's strict mode does for the API-key fallback; FOXY_AUDIT_REQUIRED logs it as an ERROR and keeps
    going. The key file and the API-key fallback are never judged here. The key is never quoted.
    """
    if len(key) >= STRONG_KEY_CHARS:
        return
    advice = ("make one with python -c \"import secrets; print(secrets.token_hex(32))\" and keep it in "
              "your secret store")
    if strict:
        raise ValueError(
            f"FoxyClient(audit_required=True): the commitment key you set is shorter than {STRONG_KEY_CHARS} "
            f"characters, so it can be guessed from the ledger, where every record names its key; {advice}.")
    if _warned_key_short[0]:
        return
    _warned_key_short[0] = True
    say = log.error if required else log.warning
    say("foxy-audit: %sthe commitment key you set (FOXY_COMMITMENT_KEY or commitment_key=) is shorter than %d "
        "characters, so it can be guessed from the ledger, where every record names its key; %s. "
        "Reported once per process.", "FOXY_AUDIT_REQUIRED is on, but " if required else "",
        STRONG_KEY_CHARS, advice)


def _bounded_metadata(meta: dict) -> dict:
    """#461 · ``meta`` without what the ledger would refuse, each drop warned once per key.

    A key outside the ledger's allowlist, or a value over its bounds (a list of
    more than 64 items, or an item longer than 256 characters), refused the
    whole batch it rode in, and that batch was re-queued for ever. This is the
    last stop before the spool, and the "field dropped" answer the register
    names: the event is recorded without that one key, and the log says which.

    Dropped, not trimmed. A cut ``request_id`` would name a request that never
    existed. Nothing the SDK builds itself reaches this: the decorator's
    metadata is bounded where it is collected (:func:`_metadata`, and
    ``adapters.response_metadata``), and the guard's own keys stay well inside
    it. What reaches it is a direct ``log_interaction(metadata=...)`` caller's.

    ``log.warning``, not ``warnings.warn``, for :func:`_reserve_provenance`'s
    reason: this runs inside ``log_interaction``, whose contract is that
    recording never disturbs the host.
    """
    clean = {}
    for key, value in meta.items():
        values = value if isinstance(value, (list, tuple)) else [value]
        if key not in _METADATA_KEYS:
            why = "is not a key the ledger accepts"
        elif (len(values) > _METADATA_MAX_ITEMS
              or any(len(str(v)) > _METADATA_MAX_CHARS for v in values)):
            why = ("is larger than the ledger accepts (at most %d items, each at "
                   "most %d characters)" % (_METADATA_MAX_ITEMS, _METADATA_MAX_CHARS))
        else:
            clean[key] = value
            continue
        if key not in _warned_bounds:
            _warned_bounds.add(key)
            log.warning(
                "foxy-audit: event_metadata[%r] %s, so it was dropped and the "
                "event recorded without it. Sent, it would have made the backend "
                "refuse every event in the same batch. Reported once per key per "
                "process.", key, why)
    return clean


_PROMPT_KWARGS = ("prompt", "user_prompt", "message", "messages", "contents",
                  "text", "input", "query")
# Prompt-side decisions that describe ENFORCEMENT the guard actually performed.
# "allowed" is deliberately absent: it says the prompt was clean, which is no
# reason to overrule a finding on the response.
_PROMPT_ENFORCED = ("blocked", "blocked_by_org_policy", "redacted")


class AuditRequiredError(RuntimeError):
    """Raised only when audit_required is enabled and durable delivery fails."""

    #: L56 · the fields when the egress check stopped the record (never a value); empty for any other failure.
    egress_fields: tuple = ()


class FoxyPolicyBlocked(RuntimeError):
    """Raised when the preflight guard blocks a prompt BEFORE the wrapped
    function runs (mode="block"). The wrapped LLM call is never made; a
    ``blocked`` audit event is emitted first. Content-blind: the message carries
    only a policy tag and a short reason label, never the offending text."""


class FoxyResponseBlocked(RuntimeError):
    """Raised when the response scan blocks a model response AFTER the wrapped
    function has already run (``response_scan="block"``). The response is never
    returned to the caller; a ``response_blocked`` audit event is emitted first.

    Its ``response_hash`` commits WHAT WAS DELIVERED, which is the honest
    statement of egress rather than of what the model produced. On a
    non-streamed block that is the whole response — a real commitment, unlike a
    prompt block, where nothing was ever produced to commit. On a stream flagged
    at its FIRST chunk it is the commitment of an empty list, because nothing
    reached the caller; on a stream cut later it covers only the chunks that
    did. (An earlier draft of this docstring claimed a real response commitment
    in every case, which the first-chunk stream contradicts.)

    Deliberately NOT a subclass of :class:`FoxyPolicyBlocked`. Code that catches
    FoxyPolicyBlocked today is entitled to assume the wrapped function never
    ran; here it did, tokens were spent, and the prompt did reach the provider.
    Silently widening that except-clause would make an upgrade change what a
    handler means. Both are RuntimeError.

    Content-blind: policy tag and a short reason label only.

    ``audit_delivery_failed`` is True when ``audit_required=True`` and the audit
    event could not be durably delivered. The block still wins and this is still
    what is raised — the security decision outranks the delivery guarantee, and
    a caller who set audit_required must not receive the response because the
    ledger was unreachable. Without this, ``AuditRequiredError`` escaped from
    inside the emit and ``except FoxyResponseBlocked`` never fired."""

    def __init__(self, message: str, audit_delivery_failed: bool = False) -> None:
        super().__init__(message)
        # L56 rework 1 (R2) · a bool, whatever `_emit_response_block` handed over as its failure.
        self.audit_delivery_failed = bool(audit_delivery_failed)


def _find_prompt(args: tuple, kwargs: dict) -> tuple:
    """THE ONE SEARCH FOR THE PROMPT: ``(found, value)``. The first prompt keyword in :data:`_PROMPT_KWARGS` that is
    not None, else the first positional string. L59 (6.7, A1.3) · the hash reads its value through
    :func:`_extract_prompt` and the Inspector reads whether it was found (INT-001), so the two can never disagree.
    ``prompt=""`` is found: an empty prompt someone passed is not a prompt the search missed."""
    for key in _PROMPT_KWARGS:
        val = kwargs.get(key)
        if val is not None:
            return True, val
    for arg in args:
        if isinstance(arg, str):
            return True, arg
    return False, ""


def _extract_prompt(args: tuple, kwargs: dict):
    """Best-effort extraction that preserves structured provider messages locally; ``""`` when nothing is found."""
    found, value = _find_prompt(args, kwargs)
    return value if found else ""


#: L59 · the run-time Inspector (``inspector.runtime``), once a client in this process runs deep; None until then.
#: The wrappers read it on every call, so a process with no deep client pays one name lookup.
_RUNTIME = None


def _install_inspector(cfg) -> None:
    """Never raises into the host (rework 1, Q6): a client whose Inspector cannot install builds, with the Inspector
    off in this process until a later deep client installs it; ``runtime.install`` logs the one WARNING."""
    global _RUNTIME
    try:
        from .inspector import runtime
    except Exception as exc:                                  # noqa: BLE001
        log.warning("foxy-audit: the Inspector is off in this process: it could not be loaded (%s).",
                    type(exc).__name__)
        return
    if runtime.install(cfg):
        _RUNTIME = runtime


def _foxys_own(fn):
    """L59 rework 1, Q1 · a public call that writes, sends or starts something runs with no window, wherever it is
    called from, so Foxy's own I/O is never a finding: building a client, ``log_interaction``, and the Inspector's
    ``report()``, ``run()`` and ``write()``. With no deep client in the process, one name lookup."""
    @functools.wraps(fn)
    def own(*args, **kwargs):
        rt = _RUNTIME
        if rt is None:
            return fn(*args, **kwargs)
        token = rt.WINDOW.set(None)
        try:
            return fn(*args, **kwargs)
        finally:
            rt.WINDOW.reset(token)
    return own


def _checked_inspect(value) -> str:
    """``FoxyClient(inspect=...)``: off or deep, in any case; anything else raises (A1.2)."""
    folded = value.strip().lower() if isinstance(value, str) else None
    if folded == "light":
        raise ValueError("FoxyClient(inspect='light'): the light mode is not in this version. Use inspect='off' "
                         "or inspect='deep'.")
    if folded not in ("off", "deep"):
        raise ValueError("FoxyClient(inspect=...) takes off or deep.")
    return folded


def _replace_prompt(args: tuple, kwargs: dict, new_prompt):
    """Return (args, kwargs) with the prompt slot swapped for ``new_prompt``.

    Mirrors :func:`_extract_prompt`'s search order EXACTLY so redaction lands in
    the same slot it read from: the first present prompt kwarg (any type — a
    redacted structured prompt keeps its shape), else the first positional string.
    ``new_prompt`` is produced by :func:`policy.redact_value`, so it has the same
    shape as the original and never clobbers a structured provider message."""
    for key in _PROMPT_KWARGS:
        if kwargs.get(key) is not None:
            new_kwargs = dict(kwargs)
            new_kwargs[key] = new_prompt
            return args, new_kwargs
    new_args = list(args)
    for i, arg in enumerate(new_args):
        if isinstance(arg, str):
            new_args[i] = new_prompt
            return tuple(new_args), kwargs
    return args, kwargs


class FoxyClient:
    @_foxys_own
    def __init__(
        self,
        api_key: str | None = None,
        endpoint: str | None = None,
        udp_host: str | None = None,
        udp_port: int | None = None,
        desktop_ping: bool = True,
        timeout: float = 5.0,
        commitment_key: str | None = None,
        commitment_key_path: str | None = None,
        salt_sidecar_path: str | None = None,
        spool_path: str | None = None,
        client_id: str | None = None,
        system_id: str | None = None,
        audit_required: bool | None = None,
        mode: str | None = None,
        response_scan: str | None = None,
        on_event=None,
        injection_classifier: bool | None = None,
        *,
        inspect: str | None = None,
    ) -> None:
        # A CONSTRUCTOR ARGUMENT, not a config field. `FoxyConfig.resolve` reads
        # the environment, and a callable cannot come from an env var — putting
        # it on the frozen config dataclass would invent a setting nobody can
        # set. See `_emit_receipt` for the contract.
        #
        # Assigned through the PROPERTY below, so construction and a later
        # `foxy.on_event = ...` are validated by the same function. As a plain
        # attribute this line was the only guarded door in a room with two.
        self.on_event = on_event
        # L59 (6.7, A1.2) · `inspect=` is code, so a value that is not off or deep raises here, as a malformed
        # system_id does; FOXY_INSPECT is deploy configuration and never raises (`config._inspect_mode`). The
        # parameter hides the standard library's `inspect` in this body, which therefore never uses it (A1.5).
        if inspect is not None:
            inspect = _checked_inspect(inspect)
        self.cfg = FoxyConfig.resolve(
            api_key=api_key,
            endpoint=endpoint,
            udp_host=udp_host,
            udp_port=udp_port,
            desktop_ping=desktop_ping,
            timeout=timeout,
            commitment_key=commitment_key,
            commitment_key_path=commitment_key_path,
            salt_sidecar_path=salt_sidecar_path,
            spool_path=spool_path,
            client_id=client_id,
            system_id=system_id,
            audit_required=audit_required,
            mode=mode,
            response_scan=response_scan,
            injection_classifier=injection_classifier,
            inspect=inspect,
        )
        # ⚠ THE CLASSIFIER SWITCH IS NOT WRITTEN ANYWHERE. It used to be pushed
        # into the policy module here, which made it process-global: a second
        # client built with `injection_classifier=False` disabled enforcement
        # for the first one, whose own config still said True. Every guarded
        # path passes `self.cfg.injection_classifier` per call instead, so this
        # client's setting reaches this client's calls and nothing else.
        # `foxy_audit.check()` and the CLI, which have no client, read the
        # environment. See policy._classifier_enabled.
        # THE DEFAULT ATTRIBUTION FOR EVERYTHING THIS CLIENT RECORDS, and the
        # door where a typo stops. Both doors are judged by the SAME RULE and
        # answered DIFFERENTLY — R3b, and the asymmetry is the decision:
        #
        #   * the KWARG is code. The person who typed it is the person who runs
        #     it, in development, and a traceback is the cheapest possible
        #     feedback. It raises.
        #   * FOXY_SYSTEM_ID is DEPLOY CONFIGURATION, usually written by someone
        #     other than the author and usually first exercised in production.
        #     Raising there would make this the only environment variable in the
        #     package able to stop a customer's process — over telemetry, from a
        #     library that promises never to break the host, and (on a
        #     compliance product sold to hospitals and banks) with the vendor's
        #     name on the outage.
        #
        # ⚠ THE COUNTER-ARGUMENT IS ANSWERED, NOT DISMISSED. Silently dropping
        # an attribution is undetectable downstream — an unattributed process
        # looks exactly like a system with no traffic — which is why this is a
        # `log.error` and not a debug line, emitted at startup, in the same
        # place and at the same instant the raise would have been, naming the
        # variable and stating the consequence. What differs is only whether the
        # service dies. The worst case here is an audit trail missing one
        # bounded field until someone fixes a variable; the worst case there is
        # a regulated customer's service down because their audit SDK did not
        # like a UUID.
        _checked_system_id(system_id, "FoxyClient(system_id=...)")
        # L58 rework 1 (R6) · the environment door's two corrections are made by
        # `_corrected_config`, which `foxy inspect` calls too, so its report shows
        # what this client runs with. The words and the raise stay here.
        self.cfg, set_aside = _corrected_config(self.cfg, system_id, audit_required)
        if "system_id" in set_aside:
            log.error(
                "foxy-audit: FOXY_SYSTEM_ID is not usable, so events from "
                "this process will carry NO AI-system attribution. They "
                "are delivered and chained exactly as before, but nothing "
                "on them says which of your systems produced them, and a "
                "system with no traffic looks the same on your dashboard. "
                "Everything else is unaffected. %s", set_aside["system_id"])
        # #462 · AUDIT_REQUIRED PROMISES THAT A CALL FAILS WHEN ITS RECORD
        # CANNOT BE CONFIRMED. With no API key nothing is ever sent, so no record
        # could be, and every call went through unrecorded without a word. The
        # two doors again: the kwarg refuses to start; FOXY_AUDIT_REQUIRED logs
        # an error and is set aside, since a process with no key records nothing
        # either way.
        if self.cfg.audit_required and not self.cfg.api_key:
            # Only the kwarg is left here: `_corrected_config` set the variable aside.
            raise ValueError(
                "FoxyClient(audit_required=True) needs an API key. With none, "
                "nothing is sent, so no call's record could ever be "
                "confirmed. Set FOXY_API_KEY or pass api_key=..., or leave "
                "audit_required off.")
        if "audit_required" in set_aside:
            log.error(
                "foxy-audit: FOXY_AUDIT_REQUIRED is on, but there is no API key "
                "(FOXY_API_KEY), so nothing is recorded or sent and no call can "
                "fail for want of a record. audit_required is off for this "
                "process. Set FOXY_API_KEY to record, and to have calls fail "
                "when a record is not confirmed.")
        if self.cfg.commitment_key:
            # L40 rework 1 (R7) · judged before the key file can fill it: only a hand-set key.
            # L42 (#636) · and before the client-id block, so a refused client writes nothing to disk.
            _judge_hand_set_key(self.cfg.commitment_key, strict=audit_required is True,
                                required=bool(self.cfg.audit_required))
        # #461 · client_id, by the same two doors. The kwarg raises; a bad
        # FOXY_CLIENT_ID is logged and set aside, and the branch below gives
        # this process the identity the spool keeps for it.
        _checked_client_id(client_id, "FoxyClient(client_id=...)")
        if not client_id and self.cfg.client_id:
            try:
                _checked_client_id(self.cfg.client_id, "FOXY_CLIENT_ID")
            except ValueError as exc:
                log.error(
                    "foxy-audit: FOXY_CLIENT_ID is not usable, so this process "
                    "uses the client id the local spool keeps for it instead. "
                    "Events are recorded and delivered as usual. %s", exc)
                self.cfg = self.cfg.__class__(
                    **{**self.cfg.__dict__, "client_id": ""})
        # #460 (b) · THE COMMITMENT KEY IS THE SDK'S OWN, NOT THE API KEY. Every request carries the API key to
        # Foxy as its bearer token, so a commitment keyed with it could be tested against guesses by whoever holds
        # it. A sending client with no key named (`commitment_key=`, FOXY_COMMITMENT_KEY) uses the key file:
        # read, or made once, beside the spool. Only when it can be neither does the API key stand in, and (c)
        # says so. A client that sends nothing keeps its plain digests and writes no file, as before.
        # L45 (#638) · before the client-id block, as L42 put the short-key check: the key file's two refusals
        # (a failing `commitment_key_path=` in code, strict mode's fallback) write no spool and no client id.
        if self.cfg.enabled and not self.cfg.commitment_key:
            self.cfg = self.cfg.__class__(**{**self.cfg.__dict__,
                                             "commitment_key": self._own_commitment_key(
                                                 commitment_key_path, strict=audit_required is True)})
        if self.cfg.enabled and not self.cfg.client_id:
            spool = EventSpool(self.cfg.spool_path or None)
            self.cfg = self.cfg.__class__(
                **{**self.cfg.__dict__,
                   "client_id": spool.get_or_create_client_id(
                       self.cfg.endpoint, self.cfg.api_key)}
            )
        if self.cfg.commitment_key and self.cfg.commitment_key == self.cfg.api_key:
            _warn_key_is_api_key()
        if _config._ATTACK_RUN is not None:
            # L86 (F8, 5.2 A5) · `foxy attack` is running. `enabled` is False, so the blocks above made no key file
            # and no client id and the one below resumes nothing and registers nothing: this client sends nothing.
            # It pings no fox for a test attack, and reads the workspace's mode from the cache beside the spool, with
            # no fetch, so a workspace's `block` still blocks. Rework 1 (R1): `attack_run` is stamped on its config,
            # so it stays not enabled, and records nothing, for its whole life, after the run too.
            self.cfg = self.cfg.__class__(**{**self.cfg.__dict__, "desktop_ping": False, "attack_run": True})
            org_policy.seed(self.cfg)
        if self.cfg.enabled:
            # Resume any events left in the local spool after a prior process exit.
            dispatch.resume(self.cfg)
            # Seed the org policy from the on-disk cache and make it eligible for
            # background refresh. Reads a small JSON file; performs no network I/O
            # and cannot fail into the caller (P4 §B2/§B3).
            org_policy.register(self.cfg)
        if self.cfg.inspect == "deep":
            _install_inspector(self.cfg)

    def _own_commitment_key(self, path_kwarg, strict: bool = False) -> str:
        """#460 · the key file's key, made first if need be; the API key when the file can be neither.

        The two doors (R3b): a path given in code that fails raises, at construction; the default path, or one
        from FOXY_COMMITMENT_KEY_FILE, logs and degrades to the API key, which `_warn_key_is_api_key` then names.

        iris-b12 · strict mode. ``strict`` is `audit_required=True` given in code: a caller who asked for every
        call to fail unless its record is confirmed did not ask for records whose commitments Foxy Audit could
        test guesses against, so the fallback refuses to start instead. FOXY_AUDIT_REQUIRED, the other door, logs
        the fallback as an ERROR and keeps going on the API key; everyone else gets the WARNING.
        """
        path = self.cfg.commitment_key_path or sidecar.default_key_path(self.cfg.spool_path)
        try:
            key, created = sidecar.load_or_create_key(path)
        except OSError as exc:
            if path_kwarg:
                raise
            if strict:
                raise OSError(
                    f"FoxyClient(audit_required=True): the commitment key file {path} can be neither read nor "
                    f"created ({type(exc).__name__}), so this process would make its commitments with the API "
                    "key, which Foxy Audit receives with every request. Fix that file's folder, point "
                    "commitment_key_path= at a file that works, or set FOXY_COMMITMENT_KEY (or commitment_key=) "
                    "to a key of your own.") from exc
            if path not in _warned_key_fallback:
                _warned_key_fallback.add(path)
                say = log.error if self.cfg.audit_required else log.warning
                say("foxy-audit: %sthe commitment key file %s can be neither read nor created (%s), so this process "
                    "makes its commitments with the API key. Fix the file's folder, or set FOXY_COMMITMENT_KEY to a "
                    "key of your own.", "FOXY_AUDIT_REQUIRED is on, but " if self.cfg.audit_required else "",
                    path, type(exc).__name__)
            return self.cfg.api_key
        if created and path not in _warned_key_created:
            _warned_key_created.add(path)
            log.warning(
                "foxy-audit: made a new commitment key at %s. Back this file up: without it you cannot prove which "
                "text a commitment came from. It never leaves this machine, and every program that shares this "
                "spool uses it.", path)
        return key

    @property
    def on_event(self):
        """The receipt callback. See :meth:`_emit_receipt` for what it is handed."""
        return self._on_event

    @on_event.setter
    def on_event(self, value) -> None:
        """⚠ A PROPERTY BECAUSE A PLAIN ATTRIBUTE HAD ONLY ONE GUARDED DOOR.

        The constructor rejected an ``async def`` callback; ``foxy.on_event = fn``
        afterwards did not, and walked straight back into the silent
        coroutine-never-awaited failure the constructor check exists to prevent.
        Both paths now route through the same validator."""
        self._on_event = _validate_on_event(value)

    def check(self, prompt, policy: str = "default"):
        """Would this prompt trip anything, under ``policy``? LABELS ONLY.

        A thin delegation to :func:`introspect.check` so the question can be
        asked from a client you already have. It uses no client state at all —
        no key, no network, no spool — which is why the module-level
        ``foxy_audit.check`` exists too and is the one to reach for when you have
        no client. CONTENT-BLIND: never returns, logs or raises the text.
        """
        from .introspect import check as _check
        return _check(prompt, policy)

    @property
    def enabled(self) -> bool:
        return self.cfg.enabled

    def _record_host_exception(self, prompt, exc, policy, agent, metadata=None,
                               system_id=None, call=None, labels=None):
        """Telemetry failure must never replace the application's exception.

        L56 rework 1 (R1) · ``labels`` are the guard's (``_labels(plan)``): it
        decided on the prompt before the call ran, so a guarded call that raises
        records that decision and its rules, as a clean call's record does."""
        try:
            self.log_interaction(prompt, exc, policy, agent,
                                 event_type="exception", metadata=metadata,
                                 system_id=system_id, _call=call, **(labels or {}))
        except AuditRequiredError:
            log.debug("foxy-audit could not capture host exception", exc_info=True)

    async def _record_async(self, *args, **kwargs):
        """Keep synchronous hashing and delivery waits off the event loop."""
        return await asyncio.to_thread(self.log_interaction, *args, **kwargs)

    # ── preflight guard ───────────────────────────────────────────────────────
    def _resolve_mode(self, decorator_mode: str | None) -> tuple[str, bool]:
        """The effective mode for THIS call, plus whether the org tightened it.

        Called once per invocation rather than captured at decoration time, so a
        workspace tightening reaches a long-running process without a restart
        (P4 §B1). Cost is a dict read; org_policy never performs I/O here."""
        return org_policy.resolve(self.cfg, decorator_mode)

    def _evaluate_preflight(self, args, kwargs, policy: str, effective_mode: str,
                            org_tightened: bool = False):
        """Run policy BEFORE the wrapped fn. Pure (no side effects): returns a
        plan dict the wrappers act on, or ``None`` for the observe path.

        plan["kind"] is one of:
          "block"  — raise after emitting a blocked event (fn must not run)
          "redact" — call fn with plan["args"]/["kwargs"] (redacted prompt)
          "allow"  — clean prompt seen under block/redact mode; record decision

        ``org_tightened`` rides along so the block message and the emitted event
        can say WHY a service whose code reads `observe` refused a prompt (§B6).
        """
        if effective_mode == "observe":
            return None
        prompt = _extract_prompt(args, kwargs)
        decision = policy_engine.evaluate(
            prompt, policy, classifier=self.cfg.injection_classifier)
        if not decision.triggered:
            return {"kind": "allow", "hash_prompt": prompt, "args": args, "kwargs": kwargs,
                    "decision": "allowed", "rules": list(decision.rules),
                    "signals": None, "reason": None, "event_type": None,
                    "org_tightened": org_tightened}
        if effective_mode == "block":
            return {"kind": "block", "hash_prompt": prompt,
                    "rules": list(decision.rules), "signals": list(decision.signals),
                    "reason": decision.reason, "org_tightened": org_tightened,
                    # Carried so _block_message can name the value the workspace
                    # ACTUALLY set. When org_tightened is True this IS the org's
                    # sdk_enforcement — see org_policy.resolve's two tightening
                    # branches, which both return the org's own mode.
                    "effective_mode": effective_mode}
        # redact_value scrubs string leaves in a prompt of ANY shape (str or a
        # structured messages= list/dict), so the wrapped fn receives a redacted
        # prompt of the same shape — never the raw original.
        redacted = policy_engine.redact_value(prompt, policy)
        surviving = policy_engine.surviving_rules(
            decision, redacted, policy, classifier=self.cfg.injection_classifier)
        if surviving:
            # FAIL CLOSED. A rule that fired on the prompt STILL fires against
            # the text that would be sent, so the finding the guard objected to
            # would reach the model while the row said "redacted". This module's
            # own docstring names the hazard, on the response side: "'redacted'
            # would silently mean 'did nothing'". It was live on the PROMPT side.
            #
            # PER FINDING, never per byte. "Did the text change?" is satisfied by
            # a neighbouring redaction that worked — an SSN scrubbed beside a
            # Presidio-only date of birth — and the date of birth still goes.
            # See policy.surviving_rules.
            #
            # Blocking, not allowing-and-relabelling: the customer chose redact
            # BECAUSE they wanted that content kept away from the model.
            #
            # kind="block", so the emitted row is a block ROW: a "blocked"
            # event_type from _emit_block, not this mode's "redacted" one
            # carrying a blocked decision. The event_type differs per mode, and
            # it is the TYPE — not the decision — that the Compliance Passport,
            # /v1/stats and the judge routing read.
            #
            # policy_rules stays the FULL set that fired. Nothing was delivered,
            # so every finding is honest evidence for this row; recording only
            # the survivors would understate what the guard saw. Which ones
            # survived is named in the exception, not on the wire — a new
            # event_metadata key is validated per request and would 422 the whole
            # batch against a backend that does not know it yet.
            return {"kind": "block", "hash_prompt": prompt,
                    "rules": list(decision.rules), "signals": list(decision.signals),
                    "reason": decision.reason, "org_tightened": org_tightened,
                    "effective_mode": effective_mode,
                    "redact_ineffective": surviving}
        new_args, new_kwargs = _replace_prompt(args, kwargs, redacted)
        return {"kind": "redact", "hash_prompt": prompt, "args": new_args, "kwargs": new_kwargs,
                "decision": "redacted", "rules": list(decision.rules),
                "signals": list(decision.signals), "reason": decision.reason,
                "event_type": "redacted", "org_tightened": org_tightened}

    def _emit_block(self, plan: dict, policy: str, agent: str | None,
                    system_id: str | None = None, call: dict | None = None) -> None:
        """Emit the blocked audit event and fire the desktop policy_breach ping.

        prompt_hash = commitment of the ORIGINAL prompt; response_hash =
        commitment of "" (the fn never ran, so there is no response)."""
        # "blocked_by_org_policy" when the workspace tightened the mode, so the
        # ledger records WHERE the decision came from and an auditor reading the
        # event later does not have to guess (§B6).
        self.log_interaction(plan["hash_prompt"], "", policy, agent,
                             event_type="blocked", system_id=system_id,
                             decision=("blocked_by_org_policy"
                                       if plan.get("org_tightened") else "blocked"),
                             policy_rules=plan["rules"], signals=plan["signals"],
                             blocked_reason=plan["reason"], _call=call)
        if self.cfg.desktop_ping:
            udp.send_ping(
                {"event": "policy_breach", "policy": policy,
                 "reason": plan["reason"], "rules": plan["rules"][:8],
                 "decision": "blocked"},
                self.cfg.udp_host, self.cfg.udp_port,
            )

    # ── response scan (OWASP LLM05) ───────────────────────────────────────────
    def _scan_response(self, value, policy: str, watch=None):
        """Scan a COMPLETE response; return a decision worth recording, else None.

        "Worth recording" is ANY rule id, not only a triggered one: a decision
        may carry ``response_scan.degraded`` / ``.unreadable`` with
        ``action="allow"``, and dropping those would put the silence back that
        this phase was sent back for. ``triggered`` still gates blocking.

        Never raises. A scanner fault must not take the caller's response with
        it — the whole point of the SDK is that its bookkeeping is invisible to
        the host application, and a regex that blew up on some exotic response
        shape swallowing that response would be the worst failure this file
        could have."""
        if self.cfg.response_scan == "off":
            return None
        try:
            decision = response_policy.evaluate_response(value, policy)
        except Exception as exc:                 # noqa: BLE001 — see docstring
            log.debug("foxy-audit: response scan failed (%s)", type(exc).__name__)
            if watch is not None:
                watch.scan_failed()              # L59 · INT-002, when the Inspector watches this call
            return None
        return decision if decision.rules else None

    def _stream_scanner(self, policy: str):
        """A per-chunk scanner, or ``None`` when nothing would act on it.

        Only ``block`` scans per chunk. Under ``observe`` the accumulated stream
        is scanned once after it ends, which is exact — there is no boundary
        window to miss anything — and there is nothing to prevent anyway."""
        if self.cfg.response_scan != "block":
            return None
        return response_policy.StreamScanner(policy)

    def _feed_scanner(self, scanner, chunk, watch=None):
        """One chunk through the scanner. Never raises, for the same reason
        :meth:`_scan_response` never raises: the caller's stream must not die of
        a fault in our bookkeeping. A scanner that fails degrades this call to
        no prevention, which is exactly what ``response_scan="off"`` already is."""
        try:
            return scanner.feed(chunk)
        except Exception as exc:                 # noqa: BLE001 — see docstring
            log.debug("foxy-audit: response chunk scan failed (%s)", type(exc).__name__)
            if watch is not None:
                watch.scan_failed()              # L59 · INT-002, the second silent site (A1.1)
            return None

    def _labels(self, plan: dict | None, rdec=None, outcome: str | None = None,
                terminal: bool = False) -> dict:
        """The decision/rules/signals/blocked_reason kwargs for log_interaction.

        An EMPTY dict when neither side flagged, so a clean call under observe
        emits the byte-for-byte identical payload it emitted before response
        scanning existed. That property is what makes "observe" a safe default.

        When both sides flagged, the rule ids MERGE — they are namespaced
        (``response_*``), so an auditor can see which side each came from. The
        ``decision`` label follows a precedence that used to be wrong:

        * a TERMINAL response outcome (a block) always wins. It is what actually
          happened to the caller, and nothing the prompt recorded outranks that.
        * otherwise the prompt keeps its label ONLY if it enforced something.
          ``"allowed"`` is not enforcement — it is a statement about the PROMPT
          — and letting it survive produced rows reading
          ``decision: "allowed", blocked_reason: "unsafe_markup"``, so the
          documented ``response_flagged`` never appeared for anyone using
          ``mode="block"`` or ``"redact"``.

        ``signals`` is passed through untouched and NEVER carries response-scan
        labels. It lands in the wire field ``pii_signals``, which the backend
        treats as a deterministic breach trigger (policy_engine.evaluate:
        ``if pii_signals: policy_breach=True``). Putting an ``unsafe_markup``
        there would turn every markup-emitting response into a graded breach on
        every existing customer's dashboard. The response findings ride in
        ``policy_rules`` instead, which is content-blind, already allowed by the
        ingest validator, and inert unless the event is an enforcement event.
        """
        decision = plan["decision"] if plan else None
        rules = list(plan["rules"]) if plan else []
        signals = plan["signals"] if plan else None
        reason = plan["reason"] if plan else None
        if rdec is not None:
            rules = rules + list(rdec.rules)
            # Coverage ids are RECORDED but carry no meaning beyond themselves.
            # They used to overwrite the prompt's decision and stamp
            # blocked_reason="scan_coverage" — under the DEFAULT observe, on
            # every call whose response is an opaque provider handle. "We could
            # not read this" is not a decision about the interaction and not a
            # reason anything was stopped. See response_policy.coverage_rule.
            #
            # ``outcome`` is therefore only consulted when rdec actually
            # TRIGGERED, which is why the call sites pass the literal label. A
            # helper that computed a different one for the coverage-only case
            # used to live here; it was dead by construction, and a mutation
            # proved it by changing its value with no test noticing.
            if rdec.triggered:
                if reason is None:
                    reason = rdec.reason
                if terminal or decision not in _PROMPT_ENFORCED:
                    decision = outcome
        if decision is None and not rules:
            return {}
        return {"decision": decision, "policy_rules": rules,
                "signals": signals, "blocked_reason": reason}

    def _emit_response_block(self, hash_prompt, response, policy: str,
                             agent: str | None, plan: dict | None, rdec,
                             metadata: dict | None, delivered: bool,
                             system_id: str | None = None, call: dict | None = None) -> bool:
        """Record the blocked response and ping the fox. Returns whether durable
        delivery of the audit event failed (``audit_required`` only).

        ``delivered`` decides the event type, and it is the honest half of this
        method. ``response_blocked`` is a terminal, locally-decided type the
        backend grades without a judge and the Compliance Passport counts as
        prevented — so it is used ONLY when nothing reached the caller. A stream
        cut after some chunks were already yielded is not prevention: those
        chunks are in the caller's application. It keeps its ordinary
        ``stream`` type, is graded normally, and is recorded as
        ``response_truncated``. Attesting prevention that did not happen, in the
        document whose whole claim is that its evidence is honest, is the one
        thing this must not do.

        ``response_blocked`` is a NEW event_type — a deliberate wire change,
        with the backend, the Passport, the dashboard and the desktop ledger
        updated to match. Reusing ``blocked`` was wrong for a second reason
        beyond the stream: it asserts the host stopped the prompt before it left,
        and on a response block the prompt DID reach the provider.

        ⚠ WHEN CHUNKS WERE DELIVERED, THE TYPE IS ``stream`` NO MATTER THE MODE.
        The first version of this wrote ``(plan and plan["event_type"]) or
        "stream"``, which under ``mode="redact"`` emitted ``redacted`` — also an
        enforcement type. So the exact bug this method exists to prevent came
        straight back through the other mode: counted as prevented egress in the
        Passport, in /v1/stats and in the enforced-rule tally, terminal so the
        judge never graded a response that HAD reached the caller, and reported
        with a reason describing only the redaction.

        The consequence is stated rather than hidden: a redacted prompt whose
        stream is then cut is NOT counted in ``redacted_events``. One row carries
        one terminal outcome, and this row's is truncation. The redaction stays
        in the evidence — its ``phi.*``/``pii.*`` rule ids are in
        ``policy_rules`` — it simply is not claimed as prevention on a row that
        delivered content."""
        if delivered:
            event_type = "stream"
            outcome = "response_truncated"
        else:
            event_type = "response_blocked"
            outcome = "blocked_response"
        delivery_failed = False
        try:
            self.log_interaction(hash_prompt, response, policy, agent,
                                 metadata=metadata, event_type=event_type,
                                 system_id=system_id, _call=call,
                                 **self._labels(plan, rdec, outcome=outcome, terminal=True))
        except AuditRequiredError as exc:
            # The security decision outranks the delivery guarantee: the caller
            # must not receive this response either way, so the block is what is
            # raised and the delivery failure rides on it. See
            # FoxyResponseBlocked.audit_delivery_failed. L56 rework 1 (R2) · the
            # failure itself is handed back (truthy), so the message can say
            # when the egress check stopped the record, and which fields.
            delivery_failed = exc
        if self.cfg.desktop_ping:
            udp.send_ping(
                {"event": "policy_breach", "policy": policy,
                 "reason": rdec.reason, "rules": list(rdec.rules)[:8],
                 "decision": outcome},
                self.cfg.udp_host, self.cfg.udp_port,
            )
        return delivery_failed

    def _with_coverage(self, decision, coverage: str):
        """Fold a stream scanner's worst coverage into a decision's rule ids.

        A CUT stream never reaches the whole-response rescan that would
        otherwise supply this, so without it a row could say "blocked, markup"
        while staying silent that half the chunks were unreadable."""
        extra = response_policy.coverage_rule(coverage)
        if extra is None or extra in decision.rules:
            return decision
        return policy_engine.PolicyDecision(
            action=decision.action,
            rules=sorted(set(list(decision.rules) + [extra])),
            signals=list(decision.signals))

    def audit(self, policy: str = "default", agent: str | None = None,
              mode: str | None = None, system_id: str | None = None):
        """Return a decorator that audits the wrapped LLM-calling function.

        `agent` records which model/agent produced the interaction (e.g.
        "gpt-4o", "claude-3-opus"); the backend folds it into the tamper-evident
        hash chain so it can't be altered after the fact (6B).

        `mode` overrides the client's configured mode for this decorator:
        "observe" (default — unchanged: run the fn, then hash), "block"
        (evaluate the prompt FIRST and raise ``FoxyPolicyBlocked`` without ever
        calling the fn on a violation) or "redact" (scrub the prompt locally,
        then call the fn with the redacted prompt).

        `system_id` attributes what this decorator records to one of the
        customer's declared AI systems, overriding the client's own
        ``system_id`` for these calls only. ⚠ THE CLIENT-LEVEL SETTING IS THE
        ONE TO REACH FOR — one process usually IS one AI system, and
        ``FoxyClient(system_id=...)`` / ``FOXY_SYSTEM_ID`` says so once instead
        of on every decorator. This override exists because the registry's own
        motivating case is a customer with SEVERAL AI products, and a monolith
        serving a mortgage bot and an internal helpdesk from one process cannot
        say so any other way short of building a second client. `agent` is here
        for the identical reason and set the precedent.

        `mode` governs the PROMPT only. What happens to the RESPONSE is the
        client's ``response_scan`` setting, which has no per-decorator override
        on purpose: a response block raises into whatever called the wrapped
        function, so it should be a deployment decision, not something scattered
        across decorators. See this module's docstring for what it promises on a
        streamed call — which is less than it promises on a normal one."""
        # ⚠ FOLD FIRST, THEN VALIDATE — #232, AND THE ORDER IS THE WHOLE FIX.
        # This matched the tag AS TYPED, so `policy="HIPAA"` missed
        # `^[a-z0-9_]{1,32}$` and became `default`: no PHI check ran, the PHI
        # reached the model, and the row chained as `default`. `evaluate()` and
        # `check()` had folded all along, so the guard's two entry points
        # disagreed about what tag the caller had asked for — which is this
        # defect's entire biography, and why the fold now lives in ONE function
        # both of them call.
        #
        # `policy` KEEPS THE CALLER'S SPELLING when the fold is a legal tag.
        # `log_interaction` is the single place `policy_tag` reaches the wire, so
        # it is the single place that can also record what was typed; threading a
        # second argument through ten call sites could only make them disagree.
        # ⚠ AT DECORATION, WHICH IS IMPORT TIME, AND IT RAISES. The comment
        # below says a typo in a decorator argument should be noisy; `mode` and
        # `policy` can afford to be noisy AND recover, because falling back to
        # `observe` / `default` still audits. A malformed attribution has
        # nothing to fall back to — see `_checked_system_id`.
        system_id = _checked_system_id(system_id, "@audit(system_id=...)")
        # #461 · `agent` has no default to fall back to either: absent is its
        # own state, so a malformed one raises here, at import, as system_id does.
        agent = _checked_agent(agent, "@audit(agent=...)")
        if not _POLICY_RE.match(policy_engine.normalise_policy_tag(policy)):
            log.warning("foxy-audit: invalid policy tag %r; falling back to 'default'", policy)
            policy = "default"
        # The decorator argument is validated ONCE, at import, where a typo should
        # be noisy. The effective mode is NOT resolved here: decorators run at
        # import, so anything captured in this closure is frozen for the life of
        # the process and an org tightening could never reach it. Each wrapper
        # resolves per call instead — a dict read (P4 §B1).
        decorator_mode = mode
        if decorator_mode is not None:
            checked = str(decorator_mode).strip().lower()
            if checked not in _MODES:
                log.warning("foxy-audit: invalid mode %r; falling back to 'observe'", mode)
                checked = "observe"
            decorator_mode = checked

        # L59 (foxy-extras plans/features-2027/f1-inspector.md, 6.7, A1.7) · THE INSPECTOR'S WINDOW. Once a client in
        # this process runs deep (`_RUNTIME` is set), every wrapper does its own work (the checks, the scan, the
        # spool, the sidecar, the send, the ping) with the window set to none, never merely restored, so Foxy's own
        # I/O is never a finding, even inside an outer audited function. A deep client then opens its own window
        # around `fn`, and a stream within each step: a step may run in another context, and a variable set in a
        # generator's body leaks into its consumer's code (Step 0, item 5). A client that is not deep runs `fn`, and
        # each step, in the window it was called in (`held`), so an outer deep function keeps what its helper does
        # (rework 1, Q2). A deep client whose watch could not begin runs them in no window: its I/O is never its
        # caller's, and the failure is counted (rework 2, Q19). `watch` is the Inspector's view of this call; the
        # record is byte for byte what it is with the Inspector off (CMP-3).
        def decorator(fn):
            if inspect.iscoroutinefunction(fn):
                @functools.wraps(fn)
                async def awrapper(*args, **kwargs):
                    rt = _RUNTIME
                    held = rt.WINDOW.get() if rt is not None else None
                    outer = rt.WINDOW.set(None) if rt is not None else None
                    deep = rt is not None and self.cfg.inspect == "deep"
                    watch = (rt.begin(fn, args, kwargs, _find_prompt(args, kwargs)[0])
                             if outer is not None and deep else None)
                    returned = observe = False
                    sent = None
                    try:
                        effective_mode, org_tightened = self._resolve_mode(decorator_mode)
                        # L56 · what log_interaction cannot see: the mode this call ran under and its
                        # arguments, whose other strings the egress check reads as text (A1).
                        call = {"mode": effective_mode, "args": args, "kwargs": kwargs}
                        plan = self._evaluate_preflight(args, kwargs, policy, effective_mode,
                                                        org_tightened)
                        observe = plan is None     # L84 · W5: observe ran no check before the call
                        if plan and plan["kind"] == "block":
                            await asyncio.to_thread(self._emit_block, plan, policy, agent,
                                                    system_id, call)
                            raise FoxyPolicyBlocked(_block_message(policy, plan))
                        call_args = plan["args"] if plan else args
                        call_kwargs = plan["kwargs"] if plan else kwargs
                        # L84 rework 1 (G1) · the prompt of the arguments the function is called with (redacted in
                        # redact mode), which W1 (a) and W5 compare and check
                        sent = _extract_prompt(call_args, call_kwargs) if watch is not None else None
                        try:
                            run_in = watch.window if watch is not None else (None if deep else held)
                            opened = rt.WINDOW.set(run_in) if run_in is not None else None
                            try:
                                response = await fn(*call_args, **call_kwargs)
                            finally:
                                if opened is not None:
                                    rt.WINDOW.reset(opened)
                        except BaseException as exc:
                            try:
                                await self._record_async(_extract_prompt(args, kwargs), exc,
                                                         policy, agent, event_type="exception",
                                                         system_id=system_id, _call=call,
                                                         **self._labels(plan))
                            except AuditRequiredError:
                                log.debug("foxy-audit could not capture async host exception",
                                          exc_info=True)
                            raise
                        returned = True
                        hash_prompt = plan["hash_prompt"] if plan else _extract_prompt(args, kwargs)
                        meta = _metadata(kwargs, response)
                        rdec = await asyncio.to_thread(self._scan_response, response, policy, watch)
                        if watch is not None:
                            watch.reply(response, rdec.rules if rdec is not None else (),
                                        self.cfg.response_scan != "off")
                        if (rdec is not None and rdec.triggered
                                and self.cfg.response_scan == "block"):
                            failed = await asyncio.to_thread(
                                self._emit_response_block, hash_prompt, response, policy,
                                agent, plan, rdec, meta, False, system_id, call)
                            raise FoxyResponseBlocked(
                                _response_block_message(policy, rdec, False, failed), failed)
                        await self._record_async(
                            hash_prompt, response, policy, agent, metadata=meta,
                            event_type=(plan and plan["event_type"]) or "interaction",
                            system_id=system_id, _call=call,
                            **self._labels(plan, rdec, outcome="response_flagged"))
                        if watch is not None:       # L78 · R1: the answer is handed over, so it is followed
                            await asyncio.to_thread(rt.follow, watch, response, meta.get("session_id"))
                        return response
                    finally:
                        try:
                            if watch is not None:
                                # L84 (51.7) · W1 (a) and W5 off the event loop, then the window's finish
                                await rt.after_async(watch, sent, policy, observe, self.cfg.injection_classifier,
                                                     returned)
                        finally:
                            # L84 rework 1 (G3) · whatever that await raises (a second cancellation too)
                            if watch is not None:
                                rt.finish(watch, returned)
                            if outer is not None:
                                rt.WINDOW.reset(outer)
                return awrapper

            if inspect.isasyncgenfunction(fn):
                @functools.wraps(fn)
                async def agen_wrapper(*args, **kwargs):
                    rt = _RUNTIME
                    held = rt.WINDOW.get() if rt is not None else None
                    step = rt.WINDOW.set(None) if rt is not None else None
                    deep = rt is not None and self.cfg.inspect == "deep"
                    watch = (rt.begin(fn, args, kwargs, _find_prompt(args, kwargs)[0])
                             if step is not None and deep else None)
                    # L84 rework 1 (Amendment 55, G9) · this body runs at the stream's first step, not at the call:
                    # W1 (a)'s line is that step's, found here (the calling line when it is read where it is called)
                    line = rt.caller_line() if watch is not None else None
                    completed = observe = False
                    sent = None
                    try:
                        effective_mode, org_tightened = self._resolve_mode(decorator_mode)
                        # L56 · what log_interaction cannot see: the mode this call ran under and its
                        # arguments, whose other strings the egress check reads as text (A1).
                        call = {"mode": effective_mode, "args": args, "kwargs": kwargs}
                        plan = self._evaluate_preflight(args, kwargs, policy, effective_mode,
                                                        org_tightened)
                        observe = plan is None     # L84 · W5: observe ran no check before the call
                        if plan and plan["kind"] == "block":
                            await asyncio.to_thread(self._emit_block, plan, policy, agent,
                                                    system_id, call)
                            raise FoxyPolicyBlocked(_block_message(policy, plan))
                        call_args = plan["args"] if plan else args
                        call_kwargs = plan["kwargs"] if plan else kwargs
                        sent = _extract_prompt(call_args, call_kwargs) if watch is not None else None   # G1
                        hash_prompt = plan["hash_prompt"] if plan else _extract_prompt(args, kwargs)
                        scanner = self._stream_scanner(policy)
                        chunks = []
                        stopped = None
                        if watch is not None:
                            rt.stream_open(watch)
                        try:
                            stream = fn(*call_args, **call_kwargs).__aiter__()
                            while True:
                                run_in = watch.window if watch is not None else (None if deep else held)
                                opened = rt.WINDOW.set(run_in) if run_in is not None else None
                                try:
                                    chunk = await stream.__anext__()
                                except StopAsyncIteration:
                                    completed = True
                                    break
                                finally:
                                    if opened is not None:
                                        rt.WINDOW.reset(opened)
                                if scanner is not None:
                                    stopped = self._feed_scanner(scanner, chunk, watch)
                                    if stopped is not None:
                                        # Scanned BEFORE the yield, so this chunk and
                                        # every chunk after it never reach the caller.
                                        # Everything already yielded already has.
                                        break
                                chunks.append(chunk)
                                if step is not None:
                                    rt.WINDOW.reset(step)
                                    step = None
                                try:
                                    yield chunk
                                finally:
                                    if rt is not None:
                                        held = rt.WINDOW.get()
                                        step = rt.WINDOW.set(None)
                        except BaseException as exc:
                            # L59 · INT-007: the consumer stopped, or its task was cancelled, before the
                            # whole-reply scan below could run.
                            if watch is not None and isinstance(exc, (GeneratorExit, asyncio.CancelledError)):
                                watch.cut()
                            try:
                                await self._record_async(_extract_prompt(args, kwargs), exc,
                                                         policy, agent, event_type="exception",
                                                         metadata=_metadata(kwargs),
                                                         system_id=system_id, _call=call,
                                                         **self._labels(plan))
                            except AuditRequiredError:
                                log.debug("foxy-audit could not capture async stream exception",
                                          exc_info=True)
                            raise
                        if stopped is not None:
                            # ``chunks`` is what was DELIVERED: the flagged chunk is
                            # excluded because it never left the host, so the
                            # commitment states egress honestly. Whether that list is
                            # EMPTY is what decides prevented-vs-truncated.
                            stopped = self._with_coverage(stopped, scanner.coverage)
                            failed = await asyncio.to_thread(
                                self._emit_response_block, hash_prompt, chunks, policy,
                                agent, plan, stopped, _metadata(kwargs), bool(chunks),
                                system_id, call)
                            raise FoxyResponseBlocked(
                                _response_block_message(policy, stopped, bool(chunks), failed),
                                failed)
                        # A completed stream is re-scanned WHOLE, in both modes. The
                        # per-chunk pass exists to prevent; this one exists to record,
                        # and it is exact: it has no carry window to miss across.
                        rdec = await asyncio.to_thread(self._scan_response, chunks, policy, watch)
                        if watch is not None:
                            watch.reply(chunks, rdec.rules if rdec is not None else (),
                                        self.cfg.response_scan != "off")
                        await self._record_async(
                            hash_prompt, chunks, policy, agent, metadata=_metadata(kwargs),
                            event_type=(plan and plan["event_type"]) or "stream",
                            system_id=system_id, _call=call,
                            **self._labels(plan, rdec, outcome="response_flagged"))
                        if watch is not None:       # L78 · R1: the stream ran to its end
                            await asyncio.to_thread(rt.follow, watch, chunks, _metadata(kwargs).get("session_id"),
                                                    stream=True)
                    finally:
                        try:
                            if watch is not None:
                                # L84 (51.7) · W1 (a) and W5 off the event loop (inline with no running loop)
                                await rt.after_async(watch, sent, policy, observe, self.cfg.injection_classifier,
                                                     completed, line)
                        finally:
                            # L84 rework 1 (G3) · whatever that await raises (a second cancellation too)
                            if watch is not None:
                                rt.finish(watch, completed)
                            if step is not None:
                                rt.WINDOW.reset(step)
                return agen_wrapper

            @functools.wraps(fn)
            def wrapper(*args, **kwargs):
                rt = _RUNTIME
                held = rt.WINDOW.get() if rt is not None else None
                outer = rt.WINDOW.set(None) if rt is not None else None
                deep = rt is not None and self.cfg.inspect == "deep"
                watch = (rt.begin(fn, args, kwargs, _find_prompt(args, kwargs)[0])
                         if outer is not None and deep else None)
                returned = streaming = observe = False
                sent = None
                try:
                    effective_mode, org_tightened = self._resolve_mode(decorator_mode)
                    # L56 · what log_interaction cannot see: the mode this call ran under and its
                    # arguments, whose other strings the egress check reads as text (A1).
                    call = {"mode": effective_mode, "args": args, "kwargs": kwargs}
                    plan = self._evaluate_preflight(args, kwargs, policy, effective_mode,
                                                    org_tightened)
                    observe = plan is None     # L84 · W5: observe ran no check before the call
                    if plan and plan["kind"] == "block":
                        self._emit_block(plan, policy, agent, system_id, call)
                        raise FoxyPolicyBlocked(_block_message(policy, plan))
                    call_args = plan["args"] if plan else args
                    call_kwargs = plan["kwargs"] if plan else kwargs
                    sent = _extract_prompt(call_args, call_kwargs) if watch is not None else None   # G1
                    try:
                        run_in = watch.window if watch is not None else (None if deep else held)
                        opened = rt.WINDOW.set(run_in) if run_in is not None else None
                        try:
                            response = fn(*call_args, **call_kwargs)
                        finally:
                            if opened is not None:
                                rt.WINDOW.reset(opened)
                    except BaseException as exc:
                        self._record_host_exception(_extract_prompt(args, kwargs), exc,
                                                    policy, agent, _metadata(kwargs),
                                                    system_id, call, self._labels(plan))
                        raise
                    returned = True
                    hash_prompt = plan["hash_prompt"] if plan else _extract_prompt(args, kwargs)
                    event_override = (plan and plan["event_type"]) or None
                    if inspect.isgenerator(response):
                        # The FOURTH shape, and the one no decoration-time check can
                        # see: a plain def that RETURNS a generator. It is detected
                        # here, at call time, and gets the same streaming treatment
                        # as the async generator above.
                        # L84 rework 1 (G9) · W1 (a)'s line, the one that called the function, found while the call
                        # is on the stack: the stream may be read and closed anywhere.
                        line = rt.caller_line() if watch is not None else None

                        def generator():
                            if watch is not None:
                                watch.step()        # L84 rework 2 (H9) · from here its own close runs `after`
                            held = rt.WINDOW.get() if rt is not None else None
                            step = rt.WINDOW.set(None) if rt is not None else None
                            completed = False
                            try:
                                scanner = self._stream_scanner(policy)
                                chunks = []
                                stopped = None
                                try:
                                    stream = iter(response)
                                    while True:
                                        run_in = watch.window if watch is not None else (None if deep else held)
                                        opened = rt.WINDOW.set(run_in) if run_in is not None else None
                                        try:
                                            chunk = next(stream)
                                        except StopIteration:
                                            completed = True
                                            break
                                        finally:
                                            if opened is not None:
                                                rt.WINDOW.reset(opened)
                                        if scanner is not None:
                                            stopped = self._feed_scanner(scanner, chunk, watch)
                                            if stopped is not None:
                                                break
                                        chunks.append(chunk)
                                        if step is not None:
                                            rt.WINDOW.reset(step)
                                            step = None
                                        try:
                                            yield chunk
                                        finally:
                                            if rt is not None:
                                                held = rt.WINDOW.get()
                                                step = rt.WINDOW.set(None)
                                except BaseException as exc:
                                    # L59 · INT-007: closed before the whole-reply scan below.
                                    if watch is not None and isinstance(exc, GeneratorExit):
                                        watch.cut()
                                    self._record_host_exception(_extract_prompt(args, kwargs), exc,
                                                                policy, agent, _metadata(kwargs),
                                                                system_id, call, self._labels(plan))
                                    raise
                                if stopped is not None:
                                    stopped = self._with_coverage(stopped, scanner.coverage)
                                    failed = self._emit_response_block(
                                        hash_prompt, chunks, policy, agent, plan, stopped,
                                        _metadata(kwargs), bool(chunks), system_id, call)
                                    raise FoxyResponseBlocked(
                                        _response_block_message(policy, stopped, bool(chunks), failed),
                                        failed)
                                rdec = self._scan_response(chunks, policy, watch)
                                if watch is not None:
                                    watch.reply(chunks, rdec.rules if rdec is not None else (),
                                                self.cfg.response_scan != "off")
                                self.log_interaction(
                                    hash_prompt, chunks, policy, agent,
                                    metadata=_metadata(kwargs),
                                    event_type=event_override or "stream",
                                    system_id=system_id, _call=call,
                                    **self._labels(plan, rdec,
                                                   outcome="response_flagged"))
                                if watch is not None:   # L78 · R1: the stream ran to its end
                                    rt.follow(watch, chunks, _metadata(kwargs).get("session_id"), stream=True)
                            finally:
                                if watch is not None:
                                    rt.after(watch, sent, policy, observe, self.cfg.injection_classifier,
                                             completed, line)      # L84 (51.7) · W1 (a) and W5
                                    rt.finish(watch, completed)
                                if step is not None:
                                    rt.WINDOW.reset(step)
                        streaming = True
                        stream = generator()
                        if watch is not None:
                            # L59 rework 1, Q8 · `fn` has run and the call is counted: a stream dropped before its
                            # first step would leave no record, so it is open from here, not from that step. L84
                            # rework 2 (H9): dropped before that step, it still runs W1 (a) and W5's checks.
                            rt.unstarted(stream, watch, (sent, policy, observe, self.cfg.injection_classifier, line))
                        return stream
                    meta = _metadata(kwargs, response)
                    rdec = self._scan_response(response, policy, watch)
                    if watch is not None:
                        watch.reply(response, rdec.rules if rdec is not None else (),
                                    self.cfg.response_scan != "off")
                    if rdec is not None and rdec.triggered and self.cfg.response_scan == "block":
                        failed = self._emit_response_block(hash_prompt, response, policy,
                                                           agent, plan, rdec, meta, False,
                                                           system_id, call)
                        raise FoxyResponseBlocked(
                            _response_block_message(policy, rdec, False, failed), failed)
                    self.log_interaction(hash_prompt, response, policy, agent, metadata=meta,
                                         event_type=event_override or "interaction",
                                         system_id=system_id, _call=call,
                                         **self._labels(plan, rdec,
                                                        outcome="response_flagged"))
                    if watch is not None:           # L78 · R1: the answer is handed over, so it is followed
                        rt.follow(watch, response, meta.get("session_id"))
                    return response
                finally:
                    if watch is not None and not streaming:
                        rt.after(watch, sent, policy, observe, self.cfg.injection_classifier,
                                 returned)                  # L84 (51.7) · W1 (a) and W5
                        rt.finish(watch, returned)
                    if outer is not None:
                        rt.WINDOW.reset(outer)
            return wrapper

        return decorator

    # ── internal ──────────────────────────────────────────────────────────
    @_foxys_own
    def log_interaction(self, prompt, response, policy: str, agent: str | None = None,
                        metadata: dict | None = None, event_type: str = "interaction",
                        decision: str | None = None, policy_rules=None,
                        signals=None, blocked_reason: str | None = None,
                        system_id: str | None = None, *, _call: dict | None = None):
        """Perform cryptographic hashing synchronously and push to AsyncDispatcher.

        The preflight guard passes ``decision`` ("allowed"|"blocked"|"redacted"),
        the fired ``signals`` (used verbatim as ``pii_signals``), the matched
        ``policy_rules`` and the dominant ``blocked_reason``. When ``decision`` is
        None the emitted payload is byte-for-byte identical to the observe path.

        The response scan adds two more ``decision`` values —
        ``response_flagged`` (recorded, allowed through) and ``blocked_response``
        (prevented) — and appends ``response_*``-namespaced ids to
        ``policy_rules``. It never touches ``signals``: see
        :meth:`_labels` for why that field is load-bearing on the backend.

        ``system_id`` is the decorator's per-call override; ``None`` falls back
        to the client's own, and both being unset is the ordinary case that
        leaves this payload byte-for-byte what 1.13.0 emitted, but for the
        commitment key id every keyed row carries from 1.20.0 (#477).

        L56 (1.21.0) · THE EGRESS CHECK runs on the finished record, before the
        spool (:mod:`egress`): a record sharing text with the prompt, the
        response or, from the decorator (``_call``), the call's other string
        arguments is stopped and counted, never sent (:meth:`_egress_stop`).
        Every record sent says ``egress_checked``; a decorated one says the
        ``guard_mode`` it ran under. ``_call`` is the decorator's: its own
        ``agent`` is fixed at decoration and is not compared; a direct caller's
        is (Amendment 6, A2).
        """
        # ⚠ OUTSIDE THE `try`, DELIBERATELY. Everything below is wrapped so that
        # telemetry can never break the host application — but that promise is
        # about the work this method PERFORMS, not about an argument that is
        # malformed before any of it starts. Inside the `try` a typo would be
        # swallowed into a debug log and every event would silently go out
        # unattributed, which is the exact outcome `_checked_system_id` exists
        # to prevent. Nothing reaches this line from the decorator but an
        # already-validated value, so a raise here can only be a direct caller's
        # bad literal, answered where they wrote it.
        attribution = _checked_system_id(
            system_id if system_id is not None else (self.cfg.system_id or None),
            "log_interaction(system_id=...)")
        # #461 · THE OTHER CALLER-CHOSEN FIELDS, ANSWERED HERE FOR THE SAME
        # REASON: a value the ledger refuses used to be sent, and its batch
        # re-queued for ever. The decorator hands this method only values it
        # checked at decoration (`policy` falls back to `default` there), so a
        # raise here can only be a direct caller's.
        agent = _checked_agent(agent, "log_interaction(agent=...)")
        if not isinstance(event_type, str) or not _POLICY_RE.fullmatch(event_type):
            raise ValueError(
                "log_interaction(event_type=...) must be 1 to 32 characters of "
                "a-z, 0-9 and _. The ledger refuses anything else.")
        if not isinstance(policy, str) or not _POLICY_RE.fullmatch(
                policy_engine.normalise_policy_tag(policy)):
            raise ValueError(
                "log_interaction(policy=...) must be 1 to 32 characters of a-z, "
                "0-9 and _ once case and surrounding spaces are folded ('HIPAA' "
                "runs as 'hipaa'). The ledger refuses any other tag.")
        try:
            if _config._ATTACK_RUN is not None:
                # L86 (F8; the Step 0 report, item 0.4) · `foxy attack` is running: the guard's decision on this
                # call, for the run to read per attack, so an app that catches FoxyPolicyBlocked itself still counts
                # as stopped by Foxy's guard. Labels only, never text; kept in this process, never sent.
                _config._ATTACK_RUN.append({"event_type": event_type, "decision": decision,
                                            "rules": list(policy_rules or ()),
                                            "mode": _call.get("mode") if _call else None})
            if self.cfg.attack_run:
                # L86 rework 1 (R7) · a client built during a run commits nothing: no salt in the customer's
                # sidecar, no hash, no record, no receipt, during the run and after it.
                return None
            # THE ONE PLACE `policy_tag` REACHES THE WIRE, so the one place the
            # fold and the typed spelling can be decided together. Rebinding
            # `policy` here also carries the canonical tag into both desktop
            # pings, which describe this same event and must not name a
            # different tag than the row does. An already-canonical tag returns
            # itself and `None`, and the payload is byte-for-byte unchanged.
            policy, typed_tag = _wire_policy(policy)
            prompt_s = hashing.canonical_json(prompt)
            response_s = hashing.canonical_json(response)
            event_id = str(uuid.uuid4())
            key = self.cfg.commitment_key or self.cfg.api_key
            if key:
                # One salt per event, stored ONLY in the customer's local sidecar.
                # record_salt returns None when it could not be stored, and the
                # event then commits unsalted — a salt that exists nowhere would
                # make the commitment permanently unprovable (see sidecar.py).
                event_salt = (sidecar.record_salt(self.cfg.salt_sidecar_path, event_id)
                              if self.cfg.salt_sidecar_path else None)
                prompt_hash = hashing.commitment_hex(prompt, key, event_salt)
                response_hash = hashing.commitment_hex(response, key, event_salt)
                # "hmac-sha256" and "sha256-legacy" keep their exact historical
                # meaning; the salted rows get their own name so old rows keep
                # verifying under the recipe they were written with.
                commitment_alg = "hmac-sha256-salted" if event_salt else "hmac-sha256"
            else:
                prompt_hash = hashing.sha256_hex(prompt_s)
                response_hash = hashing.sha256_hex(response_s)
                commitment_alg = "sha256-legacy"

            # The backend owns the tamper-evident hash chain (it re-derives each
            # link server-side), so the SDK only ships the per-interaction hashes;
            # a client-side chain_hash/timestamp would just be ignored.
            payload = {
                "event_id": event_id,
                "client_id": self.cfg.client_id,
                "event_type": event_type,
                "commitment_alg": commitment_alg,
                "prompt_hash": prompt_hash,
                "response_hash": response_hash,
                # #461 · capped at the ledger's ceiling. An estimate over ten
                # million (some 40 MB of text) was refused with its batch, for
                # ever; at the ceiling it lands and still reads as huge.
                "token_count": min(hashing.estimate_tokens(prompt_s, response_s),
                                   _TOKEN_COUNT_MAX),
                "policy_tag": policy,
                # The UNION of what the preflight guard saw and what the full
                # prompt+response sweep finds. #158: this used to be
                # `signals if signals is not None else detect_pii(...)`, so a
                # redact row — where `signals` carries the prompt's fired
                # labels — skipped the sweep entirely and the RESPONSE was never
                # examined for PII at all. Inverted in the worst direction:
                # redact is the mode chosen BECAUSE the customer cares about
                # PII, and it was the mode that looked at the response least.
                #
                # A union rather than a replacement, because the guard path's
                # signals are exact and deliberate: a redact row still carries
                # precisely what fired on the prompt. Deduped and sorted to
                # match detect_pii's own output shape — this field is chain
                # material (chain.py:68), so its ordering has to be stable.
                #
                # Each side as the guard reads it (L64 rework 3, RW15): its
                # string values, one per line. `prompt_s` and `response_s` are
                # canonical JSON, a plain string quoted with its line breaks
                # escaped, so a value at the start of a line was missed here;
                # they still feed the legacy hash and the token estimate.
                "pii_signals": _merge_signals(signals, pii.detect_pii(
                    policy_engine.personal_text(prompt),
                    policy_engine.personal_text(response))),
            }
            if agent:
                payload["agent"] = agent
            if decision is not None or policy_rules:
                # Thread the preflight decision into event_metadata without
                # disturbing the observe path (decision is None AND no rules
                # there). Rules can arrive WITHOUT a decision: a response-scan
                # coverage id records that a shape could not be read, which is
                # evidence about the scan and not a decision about the
                # interaction. It must still reach the ledger.
                meta = _reserve_provenance(metadata) if metadata else {}
                if decision is not None:
                    meta["decision"] = decision
                meta["policy_rules"] = list(policy_rules or [])
                if blocked_reason is not None:
                    meta["blocked_reason"] = blocked_reason
                if meta["policy_rules"]:
                    # Ruleset provenance rides ONLY with the rule ids it
                    # explains. A rule id alone is "Foxy says so"; the two
                    # together let an auditor read the pattern that actually
                    # matched out of a frozen, versioned registry.
                    #
                    # Gated on the rules being NON-EMPTY rather than merely on
                    # reaching this branch: a row can arrive here with a
                    # decision and an empty list, and stamping a ruleset on that
                    # would claim rules explained something when none fired. The
                    # clean observe path does not enter this branch at all, so
                    # its payload stays byte-for-byte what it was — the property
                    # that makes observe a safe default (from 1.20.0 it carries
                    # the commitment key id alone, #477).
                    meta.update(ruleset.provenance())
                payload["event_metadata"] = meta
            elif metadata:
                payload["event_metadata"] = _reserve_provenance(metadata)
            if typed_tag is not None:
                # A THIRD WAY INTO `event_metadata`, and it has to be one: a
                # miscased tag on the CLEAN OBSERVE path fires no rule and
                # carries no caller metadata, so neither branch above runs — and
                # without this the row would record a tag nobody typed with
                # nothing saying so. That is the fabrication this phase exists to
                # remove, and `policy="hipaa"` still takes neither branch nor
                # this one, which is what keeps the unaffected payload identical.
                payload.setdefault("event_metadata", {})["policy_tag_raw"] = typed_tag
            if attribution is not None:
                # A FOURTH WAY INTO `event_metadata`, and it has to be one for
                # the same reason the third does: a clean observe row under a
                # canonical tag enters none of the branches above, and an
                # attributed event is exactly as attributable when nothing
                # fired. Set AFTER `_reserve_provenance` has run, so the SDK's
                # own value is the one that survives a caller who passed a copy.
                #
                # ⚠ THE KEY IS ABSENT, NEVER NULL, when there is no attribution.
                # `schemas._system_id_is_a_system_identifier` asks whether the
                # KEY is present rather than whether `.get` came back None, and
                # a `{"system_id": null}` would 422 the whole batch — a row
                # claiming the field while holding nothing.
                payload.setdefault("event_metadata", {})["system_id"] = attribution
            if key:
                # #477 (1.20.0) · A FIFTH WAY INTO `event_metadata`, ON EVERY
                # KEYED ROW: which key made the commitments, as a non-secret id
                # (`hashing.commitment_key_id`), so `foxy explain` can pick the
                # key instead of trying each. It ends the clean path's
                # metadata-free payload for keyed rows, on purpose; an unkeyed
                # (`sha256-legacy`) row has no key to name and is unchanged.
                # Set after `_reserve_provenance`, so the SDK's value is the one
                # that survives a caller who passed a copy.
                payload.setdefault("event_metadata", {})["commitment_key_id"] = (
                    hashing.commitment_key_id(key))
            if "event_metadata" in payload:
                # #461 · the last stop: nothing the ledger refuses goes into the spool.
                payload["event_metadata"] = _bounded_metadata(payload["event_metadata"])
            # L56 · THE EGRESS CHECK, on the record as it would be spooled. A
            # match stops it here: no spool row, no sequence number, no ping,
            # no receipt, and nothing of it in a log (D1, A3, A5).
            checked, matched = egress.check(self._egress_texts(prompt, response, _call),
                                            payload, compare_agent=_call is None)
            if matched:
                self._egress_stop(matched)
                return None
            marks = payload.setdefault("event_metadata", {})
            marks["egress_checked"] = checked
            if _call is not None and _call.get("mode") in _MODES:
                marks["guard_mode"] = _call["mode"]
            # raw text goes out of scope here — never stored or transmitted

            if self.cfg.desktop_ping:
                udp.send_ping(
                    {"event": "evaluating", "policy": policy, "tokens": payload["token_count"]},
                    self.cfg.udp_host,
                    self.cfg.udp_port,
                )
            result = None
            if self.cfg.enabled:
                result = (dispatch.submit(self.cfg, payload, wait=True)
                          if self.cfg.audit_required else dispatch.submit(self.cfg, payload))
            if self.cfg.desktop_ping:
                # This confirms only local hashing and queueing. It is not a
                # backend receipt or a policy verdict.
                udp.send_ping(
                    {
                        "event": "hash_ok",
                        "policy": policy,
                        "tokens": payload["token_count"],
                        "delivery": "queued" if self.cfg.enabled else "local_only",
                    },
                    self.cfg.udp_host,
                    self.cfg.udp_port,
                )
            if self.on_event is not None:
                self._emit_receipt(payload, self.cfg.enabled)
            if self.cfg.enabled:
                return result
        except AuditRequiredError:
            # L56 (A3) · a stop under audit_required: raised as it is, naming the field.
            raise
        except Exception as exc:  # telemetry must never break the host app
            log.debug("foxy-audit observe error: %s", exc)
            if self.cfg.audit_required:
                raise AuditRequiredError("Foxy Audit could not durably deliver the event") from exc

    @staticmethod
    def _egress_texts(prompt, response, call: dict | None) -> list:
        """L56 (A1) · what the egress check compares a record with: every string of the prompt in any shape, the
        response as the response scan reads it (an exception record's message), and from the decorator the call's
        other string arguments, but the ones `_metadata` copies to the wire. Never logged, never kept."""
        texts = egress.texts_of(prompt) + egress.response_texts(response)
        if call is not None:
            texts += egress.texts_of(list(call.get("args") or ()))
            texts += egress.texts_of({k: v for k, v in (call.get("kwargs") or {}).items()
                                      if k not in _METADATA_KWARGS})
        return texts

    def _egress_stop(self, fields: list) -> None:
        """L56 · a record the egress check stopped (D1): counted for the next record this client sends, in the
        spool (A4; with no API key nothing is ever sent, so nothing is counted), named by its fields in one
        WARNING per field per process, and under ``audit_required`` raised as ``AuditRequiredError`` (A3). Never a
        value: the fields are the wire's own names. A stop the spool cannot count is said in one WARNING per process
        (rework 2, R13), naming the error's type only."""
        global _warned_uncounted
        if self.cfg.enabled:
            try:
                dispatch.note_egress_stop(self.cfg, str(self.cfg.client_id))
            except Exception as exc:                    # noqa: BLE001 (recording never disturbs the host)
                if _warned_uncounted:
                    log.debug("foxy-audit: the egress stop could not be counted (%s)", type(exc).__name__)
                else:
                    _warned_uncounted = True
                    log.warning(
                        "foxy-audit: a record was stopped before it was sent and could not be counted (%s), so Live "
                        "proof will not show the stop. Reported once per process.", type(exc).__name__)
        named = ", ".join(fields)
        fresh = [f for f in fields if f not in _warned_egress]
        if fresh:
            _warned_egress.update(fresh)
            log.warning(
                "foxy-audit: a record was stopped before it was sent: %s shares words or a flagged value with "
                "the prompt or the response, so it could carry your AI's text. Nothing of the record was "
                "spooled, sent or logged; the next record sent reports the stop as "
                "event_metadata['egress_stopped']. Keep identifiers in these fields, not text. Reported once per "
                "field per process.", named)
        if self.cfg.audit_required:
            err = AuditRequiredError(
                f"Foxy Audit stopped this record before it was sent: {named} could carry the prompt's or the "
                f"response's text, so the record was not spooled (audit_required). Keep identifiers in these "
                f"fields, not text.")
            err.egress_fields = tuple(fields)
            raise err

    def _emit_receipt(self, payload: dict, submitted: bool) -> None:
        """Hand the caller the id of the row it just wrote. CONTENT-BLIND.

        The decorator returns the wrapped function's response — a frozen public
        contract — so before this hook a consumer of the SDK could not name the
        ledger row its own call produced, and no other path exposed the id.

        BUILT FROM ``payload``, NOT FROM log_interaction's ARGUMENTS. Every value
        here is one the wire actually carries, so the receipt cannot describe an
        event different from the one recorded, and it is content-blind by
        construction: ``prompt_hash`` is a commitment, never text.

        Three properties worth stating rather than leaving to be discovered:

        * IT FIRES WHEN ``cfg.enabled`` IS FALSE TOO, with ``submitted=False``.
          The id and the decision are real even when nothing shipped, and a hook
          that only fired for keyed clients would be dead code on every offline
          run.
        * ⚠ SOME EVENTS EXIST WITH NO RECEIPT. A REAL HOLE IN THIS HOOK'S
          COVERAGE, not a wording slip. An earlier version of this docstring said
          the hook does not fire "because there is no durable row to name", and
          that is FALSE under ``audit_required=True``: ``dispatch.submit`` calls
          ``spool.enqueue``, which commits to SQLite/WAL, BEFORE it starts
          waiting. A receipt timeout therefore raises ``AuditRequiredError``
          while the row is already durable and will be delivered on a later
          flush. The caller is told the event failed, the event lands anyway, and
          no receipt was ever emitted for it — an ``event_id`` that reaches the
          ledger and that this hook can never point ``explain()`` at.

          ONE class of event has no receipt, because this call sits after the
          submit and inside the blanket handler: ``audit_required=True`` and the
          server receipt did not arrive before the deadline — spooled, delivered
          later, NOT reported here.

          Nothing else between the submit and this call can raise. The only such
          call today is the ``hash_ok`` desktop ping, and ``udp.send_ping``
          wraps its whole body in ``except Exception: return False``.

          A consumer that must account for every row cannot read "no receipt" as
          "no event". Reconcile against an export, not against this hook.
        * IT RUNS WHEREVER log_interaction RUNS. ``_record_async`` calls that
          under ``asyncio.to_thread``, so in async use the callback arrives OFF
          the event loop, on a worker thread. A Qt or Tk consumer must not touch
          widgets from it.

        Its own ``try`` because a customer's broken callback must not raise out
        of their model call — and must not reach the handler above, which would
        turn it into an ``AuditRequiredError`` about a delivery that succeeded.
        Type name only: a callback's message can carry whatever it was handed.
        """
        meta = payload.get("event_metadata") or {}
        try:
            self.on_event({
                "event_id": payload["event_id"],
                "event_type": payload["event_type"],
                "policy_tag": payload["policy_tag"],
                # From event_metadata, which the clean observe path does not
                # build at all — so these read None there, and None ("no guard
                # ran") is not [] ("the guard ran and nothing fired").
                "decision": meta.get("decision"),
                "policy_rules": meta.get("policy_rules"),
                "blocked_reason": meta.get("blocked_reason"),
                "ruleset_version": meta.get("ruleset_version"),
                "ruleset_hash": meta.get("ruleset_hash"),
                "commitment_alg": payload["commitment_alg"],
                "prompt_hash": payload["prompt_hash"],
                "response_hash": payload["response_hash"],
                "pii_signals": payload["pii_signals"],
                # ⚠ `submitted`, NOT `delivered`, AND THE DIFFERENCE IS THE
                # WHOLE POINT. Under the default `audit_required=False`,
                # `dispatch.submit` writes the local spool and returns — it says
                # nothing about the backend. With a REVOKED key every POST 401s
                # and retries forever while the event sits in the spool, and a
                # field called `delivered` would have read True on every one of
                # those. `submitted` is true in both configurations and claims
                # only what happened: the event was durably enqueued and handed
                # to the dispatcher. False means no key — nothing was submitted
                # at all.
                #
                # Under `audit_required=True` a server receipt DID come back,
                # because `submit(wait=True)` raises otherwise and this hook
                # never fires. That is a stronger guarantee than the field name
                # claims, and it is deliberately left here rather than encoded
                # in a name a reader would then over-trust in the other config.
                "submitted": submitted,
            })
        except Exception as exc:             # noqa: BLE001 — type name only
            log.debug("foxy-audit: on_event callback failed (%s)", type(exc).__name__)


def _validate_on_event(value):
    """Return ``value`` if it can serve as a receipt callback, else raise.

    ⚠ LOUD, AND THAT IS NOT A BREACH OF THE STANDING RULE. "Telemetry must never
    break the host app" governs the PER-EVENT path, where the alternative to
    swallowing is losing the customer's call. This is CONFIGURATION — and a
    mis-wired hook that only whispers at ``log.debug`` once per event is
    indistinguishable from no hook at all, which is the exact failure a receipt
    exists to remove. The mistake is here; so is the report.
    """
    if value is None:
        return None
    if not callable(value):
        raise TypeError(
            f"on_event must be callable, got {type(value).__name__}. "
            "It is invoked with one argument: the receipt dict.")
    # An `async def` callback is the mistake this SDK invites: its own decorators
    # are async-aware, so reaching for one here is natural and WRONG.
    # `_emit_receipt` calls it synchronously, so a coroutine function would
    # return a coroutine nobody awaits — the body never runs, nothing is
    # recorded, and the only trace is a RuntimeWarning about a coroutine never
    # awaited, on a line the user did not write. `__call__` is checked too:
    # `iscoroutinefunction` says False for an INSTANCE whose `__call__` is
    # `async def`, and that shape fails identically.
    #
    # ⚠ AND `isasyncgenfunction`, WHICH IS THE QUIETER HALF. An `async def`
    # containing a `yield` is an async GENERATOR function: `iscoroutinefunction`
    # is False for it, so it slipped through this check — and calling one emits
    # NO RuntimeWarning at all, not even the "coroutine was never awaited"
    # breadcrumb the coroutine case leaves. Measured: zero warnings. A silently
    # dropped receipt with no trace anywhere is strictly worse than the failure
    # this guard was added to prevent.
    def _is_async(fn):
        return (inspect.iscoroutinefunction(fn)
                or inspect.isasyncgenfunction(fn))

    if _is_async(value) or _is_async(getattr(value, "__call__", None)):
        raise TypeError(
            "on_event must be a synchronous callable; an `async def` callback "
            "would never be awaited and its body would never run. Hand the "
            "receipt to your loop yourself (for example "
            "`on_event=lambda r: loop.call_soon_threadsafe(q.put_nowait, r)`), "
            "and note that from an async call site it arrives on a worker "
            "thread, not the event loop.")
    return value


def _block_message(policy: str, plan: dict) -> str:
    """Content-blind exception message: policy tag + short reason label only.

    When the workspace tightened the mode, SAY SO. A developer reading
    FoxyPolicyBlocked from code that says `observe` would otherwise have no way
    to discover the cause, and would go looking in the wrong place (§B6).

    Which means naming the field the SDK ACTUALLY reads. This sentence said
    `enforcement_mode=block` for two releases; that is the judge-response
    setting, and org_policy.py has never read it (see SDK_ENFORCEMENT_FIELD).
    Sending a blocked developer to a different control on a different page is
    the same wrong-place problem this message exists to prevent."""
    base = (f"Foxy Audit blocked a prompt under policy '{policy}' "
            f"(reason: {plan['reason']}). The wrapped function was not called.")
    if plan.get("redact_ineffective"):
        # A developer whose code says mode="redact" and who gets a BLOCK needs to
        # know it was not a misconfiguration, and WHICH finding could not be
        # removed — otherwise the only way to find out is to guess. Content-blind:
        # rule ids are the same labels the row already carries in policy_rules,
        # and nothing from the prompt appears.
        base += (" mode='redact' was requested, but {0} still matched the "
                 "redacted prompt, so the finding would have reached the model "
                 "anyway (a finding with nothing to substitute: a Presidio "
                 "match, a value in a non-string field, a match spanning a "
                 "structured prompt's envelope, a statistical classifier "
                 "finding, which has no span to substitute). Foxy Audit blocks "
                 "rather than record a redaction that did not remove the "
                 "finding.".format(", ".join(plan["redact_ineffective"])))
    if plan.get("org_tightened"):
        # NAMES THE VALUE THE WORKSPACE ACTUALLY SET, not a guess at it. This
        # sentence hardcoded `sdk_enforcement=block`, which was true while a
        # tightening could only ever produce a block. The redact-noop route made
        # it reachable with `sdk_enforcement=redact` too — org_policy.resolve
        # returns ("redact", True) when the local mode is unset — so it started
        # telling customers a value their org had not set, which is the same
        # wrong-place problem this message exists to prevent.
        base += (" This block came from your Foxy Audit workspace policy "
                 "(sdk_enforcement={0}), not from this code's own mode. "
                 "Change it in Settings, or set FOXY_ORG_POLICY=off to ignore "
                 "workspace policy in this deployment.".format(
                     plan.get("effective_mode") or "block"))
    return base


#: Reserved-key collisions already reported, so a hot loop reports once.
_warned_reserved: set = set()

#: What the GUARD recorded, and therefore what only the guard may write.
#:
#: ⚠ ADDED AT S14, AND THE REASON IS THAT `explain` NOW READS THEM. Until then
#: these three were merely overwritten a few lines later on the guarded path, so
#: a caller's copy was harmless noise. From 1.13.0 `explain` keys its answer on
#: `decision` and `policy_rules` — "None (no guard ran) is not [] (the guard ran
#: and nothing fired)" — and neither is in `ruleset.PROVENANCE_KEYS`, so a
#: caller passing `metadata={"decision": "allowed"}` on the OBSERVE path, where
#: nothing overwrites it, made `explain` state that the guard ran on a prompt no
#: guard ever saw. That is the same fabrication this line of work exists to
#: remove, arriving through the one door left open.
_ENFORCEMENT_KEYS = ("decision", "policy_rules", "blocked_reason")


def _typed_tag(policy: str, tag: str):
    """The caller's spelling, but ONLY when the ledger will actually accept it.

    Both of the deployed validator's rules, mirrored — charset by ``fullmatch``,
    then the fold back to this row's own ``policy_tag``. Anything else returns
    ``None`` and the row simply does not carry a typed tag.

    ⚠ REFUSED, NOT TRIMMED. A 300-character `policy=` argument, or one carrying a
    newline, could be cut down to something that passes; storing a spelling
    nobody typed would put fabricated evidence in a hash chain that by design
    cannot be edited afterwards. The 64-character charset is also the cap on this
    field, which is the one allowlisted key whose length a caller controls —
    ``policy=`` takes any string and only the FOLDED form is pattern-checked.

    The separator fold is implied by ``_POLICY_RE`` today (a tag that passes it
    holds no space and no hyphen, so the substitution is a no-op) and is checked
    anyway: it is the ledger's rule, not this module's, and `_POLICY_RE` is not
    ours to promise will never widen.
    """
    if not _RAW_TAG_RE.fullmatch(policy):
        return None
    if _RAW_TAG_SEPARATORS.sub("_", policy.strip().lower()) != tag:
        return None
    return policy


#: Canonical tags whose typed spelling the ledger refused, warned once each.
#: Keyed by the CANONICAL tag, not the spelling: a spelling differs from its tag
#: only in case and surrounding whitespace, of which there are unboundedly many,
#: and a set that grows with a caller's typos is a leak. One warning per tag per
#: process is the granularity that matters anyway — "your `hipaa` calls are
#: typing something we cannot record" is the whole message.
_warned_untypable: set = set()


def _wire_policy(policy):
    """``(policy_tag, policy_tag_raw)`` for a caller-supplied ``policy``.

    Three outcomes, and the first is the one that must not move:

    * the tag is already canonical -> ``(policy, None)``, and every byte of the
      payload is what it was before this phase existed;
    * it folds to a legal tag -> the FOLDED tag on the wire, with the typed
      spelling beside it when :func:`_typed_tag` says the ledger accepts it;
    * it folds to something ``_POLICY_RE`` refuses -> ``(policy, None)``,
      untouched. The decorator never reaches this (it substituted ``default``
      already), and since #461 neither does ``log_interaction``, which refuses
      such a tag with a ``ValueError`` before it gets here: sent, the ledger
      refused it and its batch was re-queued for ever. Quietly rewriting the tag
      to ``default`` would still be a second silent substitution, so the branch
      stays as it was.

    ⚠ THE FOLD STILL HAPPENS WHEN THE SPELLING IS REFUSED, AND IT MUST. The
    two questions are separate: "which policy did the caller ask for?" is
    answered by the fold and decides whether a PHI check runs, while "can the
    ledger hold what they typed?" only decides whether a spelling is recorded
    beside it. ``policy="hipaa"`` followed by a tab folds to ``hipaa``, and
    refusing THAT fold would either 422 the batch on an illegal ``policy_tag`` or
    fall back to ``default`` — which is #232, the defect this phase exists to
    remove, re-entering through the door built to close it.

    What was missing is the SAYING SO. Such a row chains indistinguishably from
    one where the caller typed ``hipaa`` exactly: a tag nobody typed, with
    nothing anywhere recording that. So the drop is WARNED, once per canonical
    tag per process. ``log.warning`` rather than ``warnings.warn`` for the reason
    :func:`_reserve_provenance` gives — this runs inside ``log_interaction``,
    whose contract is that SDK bookkeeping never disturbs the host application,
    and ``warnings.warn`` can be configured to raise under ``-W error``.

    ⚠ AND THE ROW ITSELF STILL CANNOT SAY IT. Recording "a spelling was
    dropped" in the evidence would need a new allowlisted ``event_metadata`` key,
    which needs a backend deploy ahead of any SDK that sends it — the ordering
    S12 exists to respect. The log is the honest limit today, and it is a limit,
    not a fix.
    """
    if not isinstance(policy, str):
        return policy, None
    tag = policy_engine.normalise_policy_tag(policy)
    if tag == policy or not _POLICY_RE.match(tag):
        return policy, None
    typed = _typed_tag(policy, tag)
    if typed is None and tag not in _warned_untypable:
        _warned_untypable.add(tag)
        log.warning(
            "foxy-audit: policy=%r runs as %r, but that spelling cannot be "
            "recorded beside it: the ledger accepts a typed tag only as 1-64 "
            "characters of [A-Za-z0-9 _-] folding back to the canonical tag. "
            "The policy check and the audit trail are unaffected; what is lost "
            "is that the row can no longer show the tag was typed differently. "
            "Reported once per policy tag per process.", policy, tag)
    return tag, typed


def _reserve_provenance(metadata) -> dict:
    """A copy of ``metadata`` with the keys only the SDK may set removed.

    ``ruleset_version`` / ``ruleset_hash`` must mean "the SDK computed this" on
    EVERY path, or they mean nothing. Left alone, a caller's value passed
    straight through on the plain-metadata path, and on the guarded path a ``{}``
    from a degraded registry left a caller's value standing. ``decision`` /
    ``policy_rules`` / ``blocked_reason`` are the same promise about the GUARD
    rather than about the ruleset, and they became load-bearing in 1.13.0 when
    `introspect.explain` started reading them to decide what a row can be said
    to prove.

    The threat model is not forgery — the SDK runs in the customer's own process
    and a determined customer can always misdescribe their own trail. It is
    COLLISION: a customer who happens to use ``ruleset_version`` in their own
    metadata would silently overwrite the real one, and nothing downstream could
    tell the difference.

    The drop is WARNED, not silent, and once per process per key. Silently
    discarding a key someone deliberately passed has its own failure mode — they
    would look for their value and not find it — so the message names the key and
    says it is reserved.

    ``log.warning`` rather than ``warnings.warn`` (which policy.py uses for an
    unrecognised tag) is deliberate here: this runs inside ``log_interaction``,
    whose whole contract is that SDK bookkeeping never disturbs the host
    application, and ``warnings.warn`` can be configured to raise under
    ``-W error`` — turning a metadata collision into an application crash.
    """
    clean = dict(metadata)
    # ⚠ `dispatch.TYPED_TAG_KEYS` — `policy_tag_raw` — IS HERE FOR A THIRD
    # REASON, neither the ruleset's nor the guard's. The ledger enforces that it
    # folds to THIS row's `policy_tag`, so a caller's own copy cannot say `PCI`
    # on a `hipaa` row; what it CAN do is say a different legal SPELLING of the
    # same tag, overwrite the one the SDK computed, and leave nothing downstream
    # able to tell which of the two it is reading. The set is named in
    # `dispatch` because stripping it on the 422 path is that module's job.
    # ⚠ `dispatch.SYSTEM_ID_KEYS` — `system_id` — IS HERE FOR A FOURTH REASON.
    # From 1.14.0 the SDK OWNS this key: it validates the spelling at configure
    # time so a typo never reaches the wire, and `dispatch` degrades it on a
    # refusal — per system for a retired one, endpoint-wide for a backend that
    # cannot hold it at all. A caller setting it by hand in `metadata=` bypasses
    # BOTH. It also bypasses the override rule: `@audit(system_id=...)` beside
    # `metadata={"system_id": ...}` would have had the caller's copy win, since
    # this dict is merged before the SDK's own value is set.
    #
    # ⚠ THIS IS A BEHAVIOUR CHANGE FOR ANYONE ALREADY DOING IT, and R2 deployed
    # today, so "already doing it" means running from source against a backend
    # newer than PyPI's 1.11.0. Their hand-set attribution used to pass straight
    # through and chain; from 1.14.0 it is dropped, warned once, and replaced by
    # the configured one — which is nothing unless they configure it. Named in
    # the release notes for that reason.
    for key in (tuple(ruleset.PROVENANCE_KEYS) + _ENFORCEMENT_KEYS
                + dispatch.TYPED_TAG_KEYS + dispatch.SYSTEM_ID_KEYS
                + dispatch.KEY_ID_KEYS + dispatch.EGRESS_KEYS):
        if key in clean:
            del clean[key]
            if key not in _warned_reserved:
                _warned_reserved.add(key)
                # ⚠ THIS USED TO SAY "rename your field to keep its value", AND
                # THAT ADVICE BRICKS THE SPOOL. The backend validates
                # `event_metadata` against a 16-key ALLOWLIST and answers any
                # key it does not know with 422 "unsupported fields" — for the
                # WHOLE request, because `payload: List[LogIngest]` is validated
                # as one unit. The SDK's degrade path does not save you either:
                # `dispatch._strip_provenance` removes only the two key sets
                # it knows — `ruleset.PROVENANCE_KEYS` and
                # `dispatch.TYPED_TAG_KEYS` — so a renamed field strips nothing,
                # the `and` short-circuits, no retry fires, and every event in
                # that batch re-queues forever. Following the advice turned one
                # dropped field into an evidence outage.
                #
                # It was wrong for the two provenance keys since 1.7.0 as well —
                # `my_ruleset_version` is just as unknown to the allowlist — so
                # this is not a defect S14 introduced, only one it made reachable
                # by three more keys.
                # ⚠ THE REMEDY IS PER KEY, NOT PER SET. `_keys_phrase` learnt
                # this on the degrade path: a warning that names the wrong
                # remedy sends an operator to the wrong control. "Pass it
                # through decision / policy_rules / blocked_reason" is right for
                # the guard's three keys and NONSENSE for `system_id`, which has
                # its own argument and its own configure-time door.
                remedy = (
                    "Set it with FoxyClient(system_id=...), FOXY_SYSTEM_ID, or "
                    "@audit(system_id=...). The SDK validates the spelling "
                    "there, and degrades it correctly if the backend or the "
                    "system refuses it."
                    if key in dispatch.SYSTEM_ID_KEYS else
                    "Drop it: the SDK sets it from its own egress check and "
                    "the mode the call ran under (L56)."
                    if key in dispatch.EGRESS_KEYS else
                    "Drop it, or pass it through log_interaction's own "
                    "decision / policy_rules / blocked_reason arguments.")
                # #461 · AND A RENAMED KEY IS NOW DROPPED TOO, by
                # `_bounded_metadata`, so the warning says that rather than the
                # re-queue it used to cause. The advice not to rename stands:
                # renamed, the value is lost all the same.
                log.warning(
                    "foxy-audit: event_metadata[%r] is RESERVED: the SDK sets "
                    "it itself, from what the guard, its ruleset and this "
                    "client's configuration actually say. Your value was "
                    "dropped. DO NOT simply rename the field: the backend "
                    "accepts only the event_metadata keys it lists, and answers "
                    "any other with a 422 for the whole batch, so the SDK drops "
                    "a renamed one as well. %s Reported once per process.",
                    key, remedy)
    return clean


def _merge_signals(guard_signals, swept):
    """The wire's ``pii_signals``: the guard's labels ∪ the full sweep's.

    ``guard_signals`` is None on the observe path, where the sweep alone has
    always been the answer and stays byte-identical. On the guard path it is the
    exact list that fired on the PROMPT, which must survive verbatim — an
    auditor reading a redacted row is entitled to see what caused the redaction.

    NOT NAMESPACED, and that is a decision rather than an omission. S1 gave the
    response side a ``response_*`` vocabulary, but it lives in ``policy_rules``,
    which is metadata. This field is different in three ways that all point the
    same way:

    * it is CHAINED (chain.py:68), so two labels for one finding depending on
      the caller's mode would make cross-row analysis wrong for ever;
    * the observe path has never distinguished sides — ``detect_pii`` merges
      prompt and response into one list — so a namespace here would make a
      redact row describe the same finding differently from an observe row;
    * the question is already answerable without one. ``policy_rules`` carries
      the prompt's fired ids (``phi.email``, ``pii.ip_address``), so anything in
      ``pii_signals`` that those do not account for came from the response.

    If a reader ever needs the split explicitly, the honest place to add it is a
    new metadata key, not a second vocabulary inside chain material.
    """
    swept = list(swept or [])
    if guard_signals is None:
        return swept
    return sorted(set(guard_signals) | set(swept))


def _response_block_message(policy: str, decision, delivered: bool = False,
                            audit_delivery_failed=False) -> str:
    """Content-blind exception message for a blocked RESPONSE.

    It says plainly what a prompt block does not have to: the model DID run.
    A developer who reads "blocked" and assumes no call was made will go
    looking for a bill that does not match, so the sentence states the cost and
    the control that produced it (``response_scan``, not ``mode``) — the same
    wrong-place problem :func:`_block_message` exists to prevent.

    And when part of a stream was already delivered, it SAYS SO. A developer who
    reads "blocked" and assumes their application received nothing will not go
    looking for the chunks that are already in it."""
    base = (f"Foxy Audit blocked a model response under policy '{policy}' "
            f"(reason: {decision.reason}). The wrapped function DID run and the "
            f"provider was called; the response was withheld from the caller by "
            f"response_scan=block.")
    if delivered:
        base += (" This was a STREAM and chunks yielded before the flagged one "
                 "HAVE already reached your code: the stream was cut, not "
                 "prevented. The audit event records it as response_truncated.")
    stopped = getattr(audit_delivery_failed, "egress_fields", ())
    if stopped:
        # L56 rework 1 (R2) · the egress check stopped the record: the fields, never a value.
        base += (" audit_required is set and the egress check stopped this event before it was "
                 f"sent: {', '.join(stopped)} could carry the prompt's or the response's text, so "
                 "it was not spooled; the block still applies (see "
                 "FoxyResponseBlocked.audit_delivery_failed).")
    elif audit_delivery_failed:
        base += (" audit_required is set and this event could not be durably "
                 "delivered; the block still applies (see "
                 "FoxyResponseBlocked.audit_delivery_failed).")
    return base


#: The call's keyword arguments `_metadata` copies to the wire. L56 · their values are the record's own fields, so
#: the egress check never reads them as the call's text (f5-live-proof.md, Amendment 6, A1).
_METADATA_KWARGS = ("request_id", "trace_id", "session_id", "provider", "model", "tool_names", "retrieval_refs")


def _metadata(kwargs: dict, response=None) -> dict:
    """Keep only non-content identifiers useful to an auditor."""
    result = {}
    for key in _METADATA_KWARGS:
        value = kwargs.get(key)
        if value is None:
            continue
        if key in {"tool_names", "retrieval_refs"}:
            # #461 · at most 64 items, as `adapters.response_metadata` caps
            # tool_names: the ledger refuses a 65th, and the batch with it.
            result[key] = ([str(v)[:128] for v in value[:_METADATA_MAX_ITEMS]]
                           if isinstance(value, (list, tuple)) else [str(value)[:128]])
        else:
            result[key] = str(value)[:256]
    result.update(response_metadata(response) if response is not None else {})
    return result
