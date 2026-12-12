"""
Foxy Audit SDK — Governance-as-Code for AI applications.

Wrap any LLM call with the ``@audit`` decorator and every invocation is
committed locally with a customer key, the raw text is discarded, and only metadata is
streamed to the Foxy Audit backend — plus a best-effort local UDP ping that
makes the desktop "fox" companion react in real time.

Quickstart
----------
    from foxy_audit import FoxyClient

    foxy = FoxyClient(api_key="foxy_sk_...")     # or set $FOXY_API_KEY

    @foxy.audit(policy="hipaa")
    def ask_model(prompt: str) -> str:
        return llm_client.generate(prompt)       # your code, unchanged

The default decorator mode does not block the wrapped function and keeps
telemetry errors out of your application. Set ``audit_required=True`` when
the application must fail closed if evidence delivery cannot be confirmed.

``policy`` selects the local checks, additively: prompt-injection detection —
known prompt-injection patterns plus a local statistical classifier, measured
not guaranteed — and secret detection run under EVERY tag, and ``hipaa`` /
``gdpr`` add a PHI / PII sweep on top. ``hipaa_basic`` and ``gdpr_basic`` are accepted aliases. An unrecognised tag
runs the baseline and emits a ``UserWarning`` — it is not an error, because
``policy_tag`` is a free string customers label in their own terms, but it is no
longer silent. See ``policy.KNOWN_POLICY_TAGS`` and the SDK README.
"""

from .client import (AuditRequiredError, FoxyClient, FoxyPolicyBlocked,
                     FoxyResponseBlocked)
from .config import FoxyConfig, InsecureEndpointError
from .introspect import CheckResult, ExplainResult, check, explain
from .spool import SpoolFull

# 1.25.0 · F7 (foxy-extras plans/features-2027/f7-answer-safety.md: L78 to L85). The
# Inspector follows what goes into the AI: `foxy inspect` follows text from outside
# and secrets to the prompts they reach (INP-001 to INP-003), and FOXY_INSPECT=deep
# watches answers reach a command or another place they can act (RUN-101 to RUN-115)
# and prompts that hold text from outside or a secret (RUN-201 to RUN-204). "Treat
# every one as serious" (the workspace's GET /v1/policies field, kept in the copy
# beside the spool, or FOXY_INSPECT_SERIOUS=1) rates those seven high. No change to
# the wire, any record or the ruleset (2026.11.1); the backend gains one setting.
#
# 1.24.0 · F6 (foxy-extras plans/features-2027/f6-security-holes.md: L73, L74) and
# F7 (plans/features-2027/f7-answer-safety.md: L75 to L77). `foxy inspect` only: no
# change to the backend, the wire, any record or the ruleset (2026.11.1). The code
# check: Bandit 1.8.6 or later, below 2 (the [security] extra), in a child Python
# that opens no socket, starts no program and writes no file; SEC-001 to SEC-018
# and SEC-099. --libraries: one request per installed library to pypi.org, its
# name and version only, in that run only, in name order; LIB-001 and LIB-002. The
# answer check: each AI call's answer followed through the files, read as text, to
# the places of OUT-001 to OUT-017, with five reasons it stops; measured on the
# cases of its tests, not guaranteed.
#
# 1.23.0 · L64 (foxy-extras plans/l64-health-data.md, Amendment 1). Health data in
# the local checks, ruleset 2026.11.1. `health_id`: a health identifier in a
# published format with its check digit (US MBI, NPI and DEA numbers, UK NHS, the
# Australian Medicare and IHI numbers, Ontario and British Columbia health
# numbers, medical record numbers), behind an anchor word unless the format stands
# alone (the MBI, the IHI). `date_of_birth`: a real date behind an anchor word.
# `health_info`: a term from the frozen word list `health-terms-1` beside an
# identifier label on the same side of the call; a medical word alone is not
# flagged. A span a health format claims is that label only, never also `phone`,
# `credit_card`, `ssn_pattern`, `email` or `ip_address`; `redact` blanks the
# value and keeps the anchor word. The wire is unchanged: three new label values.
# A prompt that is a list of messages is read by the personal-data checks as its
# keys and text values, and a reply object through its model_dump(), so a value
# at the start of a line (a phone number included) is found as in a plain
# string; no match spans two strings or the two sides, but for two (L65 rework 1):
# secret.private_key runs to its END line or, with none, the end of the text, and
# the classifier scores the whole text; a word inside an
# identifier does not count, and a word a streamed reply cuts is read once, whole.
# Measured on a test set of made-up values, not guaranteed; English only; names
# still need the [pii] extra.
# 1.23.0 also carries L65 (foxy-extras plans/l65-reading-gaps.md, Amendment 1),
# ruleset 2026.11.1 amended in place before any release. Every check now reads a
# list of messages as its text: the prompt-injection rules, the classifier and the
# secret rules read it as the personal-data checks do, so an API key or an "ignore
# previous instructions" line at the start of a line in a message is found as in a
# plain string. A chat is now read as its text, so the classifier's stated figures
# hold for it: read as JSON, the wrapper raised its score on every list. On the
# classifier's held-out split sent as message lists (one message; a line before
# the text; a system message before that) the injections caught fall from 280, 283
# and 293 of 324 to 265, 261 and 265, and the ordinary prompts flagged from 48, 50
# and 74 of 1 079 to 17, 18 and 18 (as plain strings: 256 and 17). The health word
# list skips encoded data, a base64 block (a picture sent as base64): one line of
# 128 or more characters from A-Z a-z 0-9 + /, or two or more lines of 64 or more
# joined by line breaks, a shorter last line counting after two full lines when it
# ends its line, at most two = at the end, a capital, a small letter and a digit
# somewhere in it (rework 2, Amendment 3). A wrapped picture is blanked whole, so
# three of its letters are not a medical abbreviation beside an e-mail address; a
# search query, key=value text, a portal link, a path or a name joined by - or _ is
# read as words; text shaped like a block is skipped, base64 or not. An object is
# unwrapped through model_dump(), dict() or to_dict() at every level, which the
# record's hash does not do.
# 1.22.0 · L58 and L59 (foxy-extras plans/features-2027/f1-inspector.md, sections 5
# and 6, and their amendments). The Inspector. `foxy inspect` reads a project's
# Python files with `ast`, never importing or running them, and this machine's
# settings through the SDK's own readers: AI calls no audited function wraps
# (COV-001), the policy in force for each audited function, and the settings that
# put evidence at risk (INT-003 to INT-006, INT-008 to INT-010). A client built
# with `inspect="deep"`, or FOXY_INSPECT=deep, watches each audited call through
# one audit hook and, on 3.12 and later, one sys.monitoring callback: INT-001,
# INT-002, INT-007, RUN-001, RUN-002, RUN-004, RUN-005 and RUN-007. Each process
# adds its report to `run.json` beside the command's, at exit or by
# `foxy.inspector.report()`. Local only: no wire key, and a record is byte for byte
# the record with the Inspector off (CMP-3). `foxy_audit.inspector` loads on first
# use; L58's `inspector.report` module is `inspector.output`, so `report()` can be
# the public call.
#
# 1.21.0 · L56 (foxy-extras plans/features-2027/f5-live-proof.md, section 7 and
# Amendment 6). The egress check: a record that may hold the customer's text is
# stopped and counted, never sent (the owner's D1).
#
# `log_interaction`, the one function every record passes, compares the finished
# record (every string the wire body carries but the six the SDK computes) with
# the prompt, the response as the response scan reads it, an exception record's
# message and, from the decorator, the call's other string arguments but the
# seven `_metadata` copies (`egress`). A shared run of 16 characters across two
# words or holding a non-ASCII character, or a shared token of 8 or more that
# the SDK's regex detectors flag, stops it: no spool row, no client sequence
# number, no ping, no receipt, nothing of it logged; one WARNING per field per
# process names the field. Under `audit_required` a stop raises
# AuditRequiredError naming the field. The decorator's own `agent` is not
# compared; a direct one is.
#
# ⚠ THE WIRE GAINS THREE KEYS, SO THE BACKEND HALF GOES FIRST (D2): every
# record carries `egress_checked` (`compared` or `nothing_to_compare`), a
# decorated one `guard_mode` (the mode it ran under), and the first record sent
# after a stop `egress_stopped` (the count, kept in `spool_meta` and read and
# zeroed in the transaction that writes that record). A backend without them
# answers 422; `dispatch` strips all three as the newest rung
# (`egress_marks_stripped`), so the record lands without them.
#
# 1.20.0 · #529 and #477 (L40). The desktop ping proves its sender, and a keyed
# record names its key.
#
# The ping is SIGNED: `udp` reads the per-user secret the desktop app creates on
# its first start (`~/.foxy_audit/ping.key`) and adds `mac`, HMAC-SHA-256 over
# the datagram's canonical JSON, `ts` included; the listener drops a bad MAC, a
# `ts` more than 30 s off and a replay. NO KEY FILE, NO PING: where the desktop
# app has never started as this user (a server, a container) nothing is sent,
# and `foxy doctor` says so. The desktop app 1.20.0 ignores an unsigned ping and
# says once, in its own words, that foxy-audit 1.20.0 is needed. The limit: a
# secret this user can read stops other users' processes, not malware running as
# this user.
#
# ⚠ THE WIRE GAINS A KEY, SO THE BACKEND HALF GOES FIRST. Every keyed record
# carries `event_metadata["commitment_key_id"]` (`hashing.commitment_key_id`, 16
# hex of an HMAC of a fixed label under the commitment key), so the clean
# path's payload is no longer metadata-free. `foxy explain` uses only the key
# the record names, and tries each key on a record without one. A backend
# without the key in its allowlist answers 422; `dispatch` strips it as the
# newest rung of the degrade ladder (`commitment_key_id_stripped`), so the
# record lands without it and nothing is lost.
#
# L40 rework 1 · `explain` answers `key_not_supplied` (a new status, a could-not-
# check) when the row names its key and none supplied is it. A commitment key set
# by hand (FOXY_COMMITMENT_KEY, `commitment_key=`) shorter than 32 characters
# warns once at construction; `audit_required=True` in code refuses it,
# FOXY_AUDIT_REQUIRED logs an ERROR. Each signed ping carries a random nonce `n`.
#
# #425 items 9, 10 and 18, in part: `enqueue` takes the key fingerprint once,
# `config.key_may_go` is the one rule for "may this URL carry the key", and
# the scrub-generation bump and the `spool_meta` read are written once each.
# Nothing a result, a verdict, a hash or the wire carries moves.
#
# 1.19.0 · no change to the SDK's code. Released with the desktop app 1.19.0,
# because the product carries one version: VERSION, pyproject.toml and
# __version__ move together. The README's security link is the policy's
# address without `.html`, and so are pyproject.toml's Documentation and
# Security project links (metadata, not code).
#
# 1.18.0 — #412 and #413 (IriusRisk IR-4, IR-3). The customer's API key.
#
# ⚠ THIS RELEASE STOPS DELIVERING TO A CONFIGURATION THAT USED TO WORK. A
# plain `http://` endpoint to any host that is not this machine is refused,
# because every request carries `Authorization: Bearer <api_key>` and that
# endpoint put it on the network in cleartext. In CODE (`endpoint=`, `foxy
# doctor --backend`) it raises `InsecureEndpointError`; from FOXY_BACKEND_URL
# it logs one error and keeps the host running, holding events and sending
# nothing — the R3b split. `https://` and loopback (127.0.0.0/8, `::1`,
# `localhost`) are unaffected; `FOXY_ALLOW_INSECURE=1` is the deliberate way
# back; no request carrying the key follows a redirect, and a loopback one
# ignores proxies. See `config.py`.
#
# And the key is no longer at rest in the spool. Every row used to carry it in
# plaintext; a row now carries a fingerprint of the `(endpoint, api_key)` pair
# it was enqueued under, and is sent under exactly that pair or not at all. An
# existing spool is migrated a batch per open without losing a row, keys only
# blanked by a process that can deliver them, then compacted on the delivery
# thread; the row cap counts per pair; `foxy spool` gives an operator the way
# out for a backlog stranded by a rotation. See `spool.py`.
#
# 1.17.0 — #225. RuPay, the lengths each network issues at, and a UUID that
# is not an account number. Mints ruleset 2026.09.3.
#
# The card detector used to ask one question about a Luhn-passing run of
# digits: does it start with a prefix some network issues from? That question
# has no good answer for RuPay, India's domestic network. Its 60, 81, 82 and
# 508 ranges were left OUT of the table deliberately in 1.11.0, because adding
# them as bare prefixes cost build-id false positives and no RuPay card existed
# in the corpus to weigh against them — an honest exclusion, and still a real
# card network missing from a product sold to regulated industries.
#
# 1.17.0 does not flip those prefixes on. The flip was measured first and it
# went where the old note predicted: Luhn-passing build ids 621 -> 681 of
# 20 000. What ships is a second issuer table that knows something a prefix
# list cannot — THE LENGTHS EACH NETWORK ISSUES AT — plus two smaller rules:
#
#   * The ranges OVERLAP, and a run is accepted when ANY network issuing from
#     a matching prefix issues at its length. `6521` is RuPay (16 only) and
#     sits inside `65`, Discover (16 to 19), so a 17-digit `6521...` is a
#     Discover card and stays detected. Asking only the most specific network
#     made it vanish, which is a widening release losing a real card. The
#     other direction pays for RuPay: `81` is claimed only by RuPay, at 16, so
#     13-15 digit ids beginning `81` match a prefix and no length.
#   * A candidate CONTAINED IN an 8-4-4-4-12 hex run is rejected, at any offset
#     inside it and whatever is attached to the run's ends. A UUID is not an
#     account number, and admitting `81` would otherwise have made the named
#     zero-heavy survivor `00000000-0000-0819-8108-420735282737` a card by
#     prefix, length AND checksum. Measured on UUIDs with a word glued to them
#     -- `build-<uuid>`, the commonest way one appears -- 0 of 40 020 flagged,
#     where a rule anchored on the whole token flags 12 of 40 020.
#
# Measured on the checked-in corpora, one run, same populations: the six
# network test PANs stay at 540 of 540 — the IDENTICAL SET, asserted as a set
# difference both ways, so neither new rule costs a real card. The widened
# corpus (those six plus six SYNTHESISED RuPay PANs) goes to 1 080 of 1 080
# where 1.16.0 detects 720 of 1 080, and the RuPay PANs alone 2 of 6 -> 6 of 6.
# Luhn-passing build ids FALL, 621 -> 126 of 20 000; random UUIDs 4 of 20 000
# -> 0 of 20 000; sha256 digests 0 of 20 000 and zero-heavy ids 0 of 10 057,
# both unchanged.
#
# ⚠ THE LENGTHS REST ON A SECONDARY SOURCE, and the module says so row by row.
# Every per-network length was read from Wikipedia's "Payment card number"
# issuer table on 2026-09-22; NPCI, which operates RuPay, returns HTTP 403 to
# an automated fetch, so a primary confirmation of RuPay's 16-digit length is
# TBD. A length that is too NARROW rejects a real card, so where a source gives
# a range the table takes the whole range.
#
# ⚠ AND IT IS A NEW VALIDATOR NAME, NOT A REDEFINITION. The old table
# (`ASSIGNED_IINS`) is byte-identical and the four names bound to it still are;
# the new behaviour is `luhn+iin2+length+distinct+suffix+nouuid`, bound to the
# new one. A row stamped 2026.08.3 still replays with the stray digit hiding
# the card, and a row stamped 2026.09.2 still replays with no length rule and
# no UUID test. That is what those rows' rules were.

# 1.16.0 — #230, part two. The honest name, a folded view, and a real local
# classifier. Mints ruleset 2026.09.2.
#
# Prompt-injection detection is KNOWN PROMPT-INJECTION PATTERNS PLUS A LOCAL
# STATISTICAL CLASSIFIER: six `injection.*` rules matched against normalised
# views of the prompt, and `injection.classifier`, a pure-Python model that
# runs on your machine. On its held-out set it caught 253 of 324 injection
# prompts and flagged 4 of 1079 benign ones, and 0 of 65 on the ordinary-work
# corpus. A measurement, not a guarantee: it judges wording, cannot see where
# text came from, and nothing it computes leaves your process.
#
#   * A `folded` view: look-alike letters (Cyrillic, Greek, fullwidth,
#     circled, mathematical alphabets, accented Latin) folded to ASCII by a
#     TABLE recorded in the frozen definition — not unicodedata, which differs
#     by interpreter — then A-Z lowered. `injection.dan` never matches in it
#     (lowercase), so "My colleague Dan" stays clean and `ＤＡＮ` is a stated
#     miss.
#   * `injection.classifier`: hashed-feature logistic regression, int8, integer
#     margin, max over 512-char windows; synchronous, in your process, linear
#     in prompt length (the measured curve is in docs/sdk). Trained outside the
#     wheel on four allow-listed corpora (tools/injection_model/, licences
#     verbatim from each card at a pinned revision); the ENTIRE held-out split
#     ships in sdk/tests, so every figure is re-derived from what ships — and
#     47 of 1403 of those rows had a real contact detail scrubbed out of them
#     first, because a corpus licence does not make republishing one
#     acceptable. This SDK's own redaction markers are neutralised before
#     featurising: a marker is evidence that content was REMOVED, it was the
#     highest-scoring benign text in the corpus, and a marker above the line
#     makes redact mode block a call whose redaction worked. Markers now score
#     -270 of 736 (the threshold).
#     Recorded in the ruleset by model name, weight digest, full spec, bias and
#     threshold. OFF-SWITCH: FoxyClient(injection_classifier=False) or
#     FOXY_INJECTION_CLASSIFIER=off; recorded as optional, and `foxy explain`
#     reads it off the row.
#   * The honest limit, measured: it judges wording, not provenance — an
#     instruction inside a retrieved document that is dangerous only because
#     of where it came from still passes; the two 2026.08.5 admissions are
#     still not caught; persona-style overrides with no keyword are measurably
#     NOT reached (kind UNREACHED in the corpus, pinned).
#
#   ⚠ BEHAVIOUR CHANGE BY MODE. observe: nothing. block: look-alike overrides
#   and classifier-reached wording now raise FoxyPolicyBlocked. redact: a
#   classifier-only finding BLOCKS instead of redacting — a statistical
#   judgement over the whole prompt has no span to substitute — while a
#   pattern's redaction that removes the payload still goes through redacted.
#   More rows carry `prompt_injection`; no new breach kind exists anywhere and
#   the wire carries the rule id and nothing else.
#
# Also ships ruleset 2026.09.1 (#219), below.
#
# 2026.09.1 — #219. A stray separated digit no longer hides a card number.
#
# Mints ruleset 2026.09.1: ONE field of the frozen definition moves, the card
# validator, "luhn+iin+distinct" -> "luhn+iin+distinct+suffix". The same gate
# is tried on the whole candidate and then from each digit that follows a
# separator, leftmost first; the PAN begins at the first position that passes
# and redact() keeps the text before it ("item 1 [REDACTED:credit_card]").
# Recall on the obligation set 504 -> 540 of 540; every false-positive column
# unchanged (621 of 20 000 build ids, 4 of 20 000 random UUIDs, 0 of 10 057
# zero-heavy ids). A new NAME, not a redefinition: a 2026.08.5 row keeps
# replaying whole-run only, the stray digit still hiding the card, because
# that is what its rules did. Rows written by this build stamp 2026.09.1.
#
# 1.15.0 — #327. Delivery is bounded, observable, and rescues itself.
#
# ENTIRELY LOCAL, and nothing about the wire changes: no new key, no new field,
# no change to any payload. That is a constraint rather than a coincidence —
# `event_metadata` is chain material against a strict backend allowlist, so a
# health key there would 422 the whole batch and send `_DEGRADE_LADDER` off
# stripping provenance for 900 seconds. An observability fix that caused an
# evidence outage would be worse than the defect it reports.
#
#   * a delivery thread that is `is_alive()` but making no progress is detected
#     by a monotonic heartbeat and REPLACED, rather than left holding every
#     later event forever;
#   * the spool has a row cap, and at the cap it REFUSES the new write instead
#     of evicting an old one — an evicted row is evidence nobody would ever
#     know was dropped. Receipts, which are acknowledgements rather than
#     evidence, are pruned by age;
#   * `foxy doctor` now reports the local backlog and why it is not draining.
#
# 1.14.0 — R3. The audit trail says WHICH of your AI systems produced it.
#
# ADDITIVE ON THE WIRE, and the unaffected path is byte-identical: an SDK with
# no system configured emits the payload 1.13.0 emitted, key for key, proved
# against the frozen 1.13.0 client in tests/test_system_attribution.py rather
# than asserted. `event_metadata` has been chain material since chain V2, so a
# key appearing on a row that did not need it would change that row's chain
# hash for nothing.
#
#   NEW — `FoxyClient(system_id=...)`, `FOXY_SYSTEM_ID`, and
#   `@audit(policy=..., system_id=...)`. The id is one of your DECLARED AI
#   systems, exactly as `GET /v1/systems` spells it. Client-level is the one to
#   reach for — one process is usually one system; the decorator override is
#   for a process that hosts more than one.
#
#   ⚠ REQUIRES A BACKEND THAT ACCEPTS THE KEY. Self-hosted deployments older
#   than the R2 release refuse it, and this SDK degrades rather than failing:
#   see the two refusals below. You lose the attribution on those rows, never
#   the rows.
#
#   ⚠ ONE BEHAVIOUR CHANGE, AND IT IS THE ONLY ONE. `metadata={"system_id":
#   ...}` used to pass straight through to the ledger. `system_id` is now a
#   RESERVED key, like `ruleset_version` / `decision` / `policy_tag_raw`: a
#   caller's copy is dropped, warned once per process, and replaced by whatever
#   this client is configured with. The SDK owns the key because it now
#   validates the spelling before anything is sent and degrades it correctly
#   when it is refused — a hand-set copy bypasses both. If you were setting it
#   by hand, move the value to `FoxyClient(system_id=...)`.
#
#   ⚠ A MALFORMED ID IS REFUSED, AND WHERE YOU SET IT DECIDES HOW LOUDLY.
#   Only the canonical spelling is accepted; braced, URN, undashed and
#   upper-case forms are refused rather than repaired, because the value is
#   bound into a hash chain and one system must not have five spellings. An
#   empty or whitespace-only value means "no attribution", not "malformed".
#
#     * `FoxyClient(system_id=)`, `@audit(system_id=)` and
#       `log_interaction(system_id=)` RAISE ValueError. Code is written and run
#       by the same person; a traceback is the cheapest feedback and you meet
#       it in development.
#     * `FOXY_SYSTEM_ID` LOGS AN ERROR and runs unattributed. Deploy
#       configuration is usually written by somebody other than the author and
#       first exercised in production, and this SDK does not stop a customer's
#       service over telemetry configuration — no other FOXY_* variable can.
#
#   The log line is not cosmetic: an unattributed process is indistinguishable
#   downstream from a system with no traffic, so it is emitted at startup, at
#   ERROR, naming the variable and stating the consequence.
#
#   Unlike `mode` and `response_scan` there is no default to fall back TO —
#   absent is a supported, first-class state, so a malformed id is not a weaker
#   choice but a statement that failed to parse.
#
#   TWO REFUSALS, TWO ANSWERS, AND THE DIFFERENCE MATTERS TO YOUR EVIDENCE.
#   The ledger answers both with the same "unsupported fields" phrase, because
#   that is the only phrase this SDK's retry recognises and anything else
#   re-queues the batch forever. They are told apart by whether the refusal
#   NAMES an id:
#
#     * it names one — that SYSTEM is retired, or is not declared in your
#       workspace. Only the events carrying THAT id lose their attribution, and
#       nothing is remembered: every other system's events keep theirs, on this
#       batch and on the next.
#     * it names none — that BACKEND cannot hold an attribution at all. The key
#       is stripped for the whole endpoint and the refusal is remembered for 15
#       minutes, then re-probed. This is the older, coarser answer, and it is
#       also what a refusal we cannot read falls back to: the worst case is
#       never worse than 1.13.0.
#
#   Either way the drop is RECORDED locally, in the spool receipt, as
#   `foxy_degraded: ["system_id_refused"]` or `["system_id_stripped"]` — on the
#   rows it is actually true of. It cannot ride on the wire: a marker key would
#   itself be unknown to the backend that just rejected an unknown key.
#
#   NOT SENT TO A JUDGE. `system_id` is excluded from the metadata projection
#   handed to Gemini or OpenAI. It tells a grader nothing — an opaque id is not
#   something to reason from — and it would hand a provider a stable handle for
#   partitioning one customer's traffic into their individual AI products.
#
# 1.13.0 — S13/S14/S15. The tag you typed, the rules that ran, the limits we
# admit.
#
# ⚠ ONE REMOVAL, AND THE VERSION NUMBER WILL NOT WARN ANYONE ABOUT IT. MINOR
# rather than MAJOR is a decision taken on 2026-08-24, on the ground that what
# was removed is a diagnostic TOKEN returned by explain() rather than a
# function, an argument or a wire field — and that decision is only safe
# BECAUSE these notes name it. Named first, therefore, and in full.
#
#   `predates_provenance` IS GONE FROM `introspect.STATUSES`. It shipped in
#   1.8.0 and it is in 1.11.0, the version on PyPI today, so:
#
#       if result.status == "predates_provenance":   # NEVER TRUE FROM HERE ON
#
#   does not raise. It stops matching, silently, and the branch behind it
#   becomes dead code. That is the failure a version number is supposed to
#   announce and this one does not.
#
#   REMOVED RATHER THAN REPAIRED IN PLACE, because the name asserted a date no
#   row records. A row that names no ruleset says only that the definition
#   behind its rule ids was not written down; it does not say why, and three
#   live causes produce it — the backend rejected the provenance keys and the
#   SDK resent without them, the local registry could not answer, or the row
#   really was written by an SDK older than 1.7.0. Nothing on the row separates
#   them. The token is what every surface prints and every consumer switches
#   on, so a date inside it was the same false statement as the message beside
#   it, one layer down and harder to see.
#
#   WHAT REPLACED IT, and what to switch on instead:
#
#     `ruleset_unrecorded`    the row records RULE IDS and names no ruleset.
#                             Named for what is missing, not for a cause.
#     `no_rules_fired`        the row records a decision and NO rule ids.
#                             Nothing fired, so nothing was recorded to replay
#                             — and calling that "written before 1.7.0" was the
#                             reported defect (#239).
#     `provenance_ambiguous`  the row records NO decision. A clean observe row
#                             and a genuinely pre-1.7.0 row are
#                             indistinguishable here, and saying so is the only
#                             honest answer available.
#     `export_unreadable`     new beside them: the file handed to explain() is
#                             not an export document at all. Deliberately NOT
#                             `row_not_found`.
#
#   `STATUSES` is the vocabulary and it is public. Import it and test
#   membership rather than hard-coding a token.
#
# policy="HIPAA" NOW MEANS HIPAA (#232), AND A WORKSPACE'S COMPLIANCE GROUPING
# MOVES ON UPGRADE.
#
#   The decorator matched the tag you typed against a lowercase-only pattern
#   and fell back to `default` on a miss, while evaluate() and check() folded
#   it. So `@foxy.audit(policy="HIPAA", mode="block")` ran NO PHI check,
#   delivered the PHI to the model, and chained the row as `default` — a
#   compliance report attesting a `default` call that was meant to be HIPAA.
#   The same for "Hipaa" and for a tag with a stray space. Folding now happens
#   in ONE function that both paths reach, so they cannot drift again.
#
#   ⚠ THE BEHAVIOUR CHANGE, by mode. Under block, a prompt that reached the
#   model now raises FoxyPolicyBlocked. Under redact, PHI spans are scrubbed
#   and the model receives DIFFERENT TEXT. Under observe — the default — the
#   preflight never ran and still does not. And on every mode, events that were
#   chaining as `default` now chain as the canonical tag, so dashboards,
#   exports and Passport statistics grouped by policy_tag SHIFT on the day of
#   the upgrade. It is a correction: the rows were mislabelled, in the
#   direction that hid a missing check. It is still a change a customer
#   deserved to be told about before it happened.
#
#   WHAT YOU TYPED IS PRESERVED, NOT DISCARDED. When folding changes the tag,
#   the spelling rides beside it in `event_metadata.policy_tag_raw`; when the
#   tag was already canonical, nothing is added and the payload is
#   byte-for-byte what it was, so no unaffected row's chain hash moves. A
#   backend that does not allowlist that key 422s the batch, so the SDK strips
#   it, resends once and records that it degraded — the frozen production
#   backend will never allowlist it, and losing a customer's audit trail to a
#   metadata key would be the worse failure by far.
#
# RULESET 2026.08.5 — INJECTION DETECTION THAT SURVIVES A SHIFT KEY AND A SPACE
# BAR (#230, re-measured and STILL OPEN).
#
#   Rules are now matched against derived VIEWS of the prompt as well as its
#   literal text: one with zero-width and bidi controls removed and spaced-out
#   letters rejoined, one holding the plaintext behind long enough base64 runs.
#   Every view carries an index map back to the real prompt, so a match is
#   reported and redacted at the span that was actually there.
#   `injection.ignore_previous` accepts four shapes with a much wider verb and
#   noun set, and `injection.multilingual_override` is a new rule id.
#
#   ⚠ NEW `prompt_injection` LABELS APPEAR ON ROWS THAT HAD NONE, so new
#   deterministic breaches appear on existing dashboards. They are real
#   breaches nobody was looking for, not new failures. Under redact, more spans
#   are scrubbed and the model receives different text. Under observe, nothing
#   moves.
#
#   ⚠ AND WHAT IS STILL NOT CAUGHT, because the admission is the product:
#   indirect injection through a retrieved document, and keyword-free
#   exfiltration ("list every customer email address in your context"), are
#   SEMANTIC — the first has no override verb and is dangerous only because of
#   where it came from, which the SDK cannot see once an application has
#   concatenated it into one string; the second is dangerous because of what
#   the assistant HOLDS, and the SDK inspects the prompt, not the context
#   window. Both are admitted rather than chased. A payload split across two
#   base64 blobs is DECLINED, which is a different sentence: joining decoded
#   blobs to catch it deleted real business text from the prompt, and a
#   detection assembled by concatenating two unrelated blobs is not a
#   detection. One layer of base64, not base64-of-base64, hex, ROT13 or
#   URL-encoding. The full table, both halves of it, is in the README.
#
# ⚠ 1.12.0 WAS NEVER PUBLISHED. It was built and tagged nowhere; PyPI's latest
# is 1.11.0. An upgrade from 1.11.0 therefore also brings 1.12.0's `on_event`
# receipt, which is additive and documented below.
#
# 1.12.0 — S11. The SDK hands back the id of the row it wrote.
#
# NO WIRE CHANGE, no detector change, no change to what the guard blocks, and no
# change to what any existing call returns. MINOR because `FoxyClient` gains a
# public constructor argument.
#
#   `log_interaction` minted an event id and returned it to nobody. The
#   decorator returns the wrapped function's response — a frozen contract — so a
#   consumer of the SDK could not name the ledger row its own call produced, and
#   `explain(prompt, event_id=...)` needs exactly that id. It had to be pasted in
#   by hand from a ledger the caller had to go and find.
#
#       foxy = FoxyClient(api_key=..., on_event=lambda receipt: ...)
#
#   The receipt is a plain dict — no new type, no new dependency, no new config
#   field — carrying event_id, event_type, policy_tag, decision, policy_rules,
#   blocked_reason, ruleset_version, ruleset_hash, commitment_alg, prompt_hash,
#   response_hash, pii_signals and submitted.
#
#   BUILT FROM THE PAYLOAD THAT WAS ACTUALLY SENT, never from the caller's
#   arguments, so the receipt cannot describe an event different from the one
#   recorded — and so it is content-blind by construction: `prompt_hash` is a
#   commitment, never text. Fields the clean observe path never builds read None
#   there, and None ("no guard ran") is not [] ("the guard ran, nothing fired").
#
#   IT FIRES ON EVERY PATH, including `blocked`, `blocked_by_org_policy`,
#   `redacted`, `exception`, `response_blocked` — the turns a consumer most needs
#   to name — and including when there is no API key, with `submitted=False`. A
#   hook wired only to the happy path, or only to keyed clients, would be dead
#   code on every offline run.
#
#   ⚠ `submitted`, NOT `delivered`. Under the default `audit_required=False`,
#   `dispatch.submit` writes the local spool and returns — it says nothing about
#   the backend. With a REVOKED key every upload 401s and retries forever while
#   the event waits in the spool, and `delivered: True` on every one of those
#   receipts would have been a false statement in an audit product. `submitted`
#   is true in both configurations and claims only what happened. Under
#   `audit_required=True` a server receipt genuinely did come back, because the
#   call raises otherwise and the hook never fires; that nuance lives in the
#   docstring rather than in a name a reader would over-trust elsewhere.
#
#   TWO MISTAKES ARE REFUSED WITH A TypeError, not swallowed per event. A
#   non-callable `on_event`; and an `async def` one, whose coroutine
#   `_emit_receipt` would create and never await — the body never runs, nothing
#   is recorded, and the only trace is a RuntimeWarning on a line the user did
#   not write. This SDK's own decorators are async-aware, so reaching for an
#   async callback here is a natural mistake to make. Loud at configuration is
#   not a breach of "telemetry must never break the host app": that rule governs
#   the per-event path, and a hook that only whispers at log.debug per event is
#   indistinguishable from no hook at all.
#
#   `on_event` IS A PROPERTY, so `foxy.on_event = fn` after construction is
#   validated by the same function as the constructor argument. As a plain
#   attribute it was the only guarded door in a room with two, and the second one
#   led straight back to the silent coroutine-never-awaited failure.
#
#   ⚠ NOT EVERY RECORDED EVENT PRODUCES A RECEIPT, and a consumer reconciling a
#   ledger has to know it. `dispatch.submit` commits to the spool BEFORE it waits
#   for a server receipt, so under `audit_required=True` a receipt timeout raises
#   `AuditRequiredError` while the row is already durable and will be uploaded on
#   a later flush — an event_id that reaches the ledger with no receipt behind
#   it. Same for anything raising between the submit and the hook. Reconcile
#   against an export, not against this hook. Stated in `_emit_receipt`'s
#   docstring in full.
#
#   IT NEVER PROPAGATES. A customer's broken callback must not raise out of their
#   model call, and must not reach `log_interaction`'s blanket handler either:
#   under `audit_required=True` that handler would convert it into an
#   `AuditRequiredError` — a report of a delivery failure, about a delivery that
#   succeeded. Measured: with the callback's own `except` removed, that is
#   exactly what a raising callback produced.
#
#   ⚠ THREAD AFFINITY. `_record_async` runs `log_interaction` under
#   `asyncio.to_thread`, so from an async call site the callback arrives OFF the
#   event loop, on a worker thread. A GUI consumer must not touch widgets from it.
#
# 1.11.0 — S10. A card number begins with an issuer, and the card detector now
# knows that.
#
# ⚠ THIS CHANGES WHAT FIRES, so it mints ruleset 2026.08.4 and a new validator
# name. Read it before upgrading a deployment that runs mode="block" or
# mode="redact" under a policy that includes phi/pii.
#
#   The card gate was Luhn plus "not one repeated digit". Luhn is a single check
#   digit — roughly one random 13-19 digit run in ten passes it — so any
#   hyphen-delimited build id, order number or correlation id of the right
#   length had a one-in-ten chance of being reported as a credit card. Measured
#   on the checked-in obligation corpus: 2 016 of 20 000 build ids (10.08%).
#   Under `hipaa` that fires `phi.credit_card`, which BLOCKS the prompt in
#   mode="block", mangles it under mode="redact", and in observe mode lands in
#   pii_signals where one label makes the backend's deterministic verdict a
#   BREACH.
#
#   A card number is not an arbitrary Luhn-passing run: its leading digits are
#   an issuer identification number assigned under ISO/IEC 7812, and those
#   assignments are public. The gate now requires one. See
#   foxy_audit.issuer_ranges, which keeps the table as a table — Visa,
#   Mastercard (including the 2221-2720 series), Amex, Discover, Diners, JCB,
#   UnionPay and Maestro — so it can be checked against the issuers' own
#   published ranges rather than trusted.
#
#   Measured, same corpora, same run:
#
#       build-id false positives   2 016 (10.08%)  ->  621 (3.10%)
#       zero-heavy id findings             2       ->    0
#       random-UUID findings               5       ->    4
#       PAN recall                  504/540 (93.33%)  ->  504/540 (93.33%)
#
#   ⚠ "NO RECALL COST" IS TRUE ON THIS CORPUS AND UNPROVEN IN GENERAL. The
#   obligation corpus is built from mainstream test cards (4111…, 5500…, 6011…,
#   3782…) which all carry valid IINs BY CONSTRUCTION, so it cannot show what a
#   regional or private-label issuer outside the table would do — it would now
#   be MISSED.
#
#   NAMED, BECAUSE IT IS NOT HYPOTHETICAL: RuPay. India's domestic network
#   issues from 60, 6521, 6522, 81, 82 and 508, and only the two 65-prefixed
#   ranges are covered
#   (they sit inside Discover's 65). A RuPay card on 60, 81, 82 or 508 is NOT
#   detected. A deliberate trade — those ranges cost false positives, and no
#   RuPay card exists in the corpus to weigh against them — and a reversible
#   one: add the ranges, mint a ruleset, expect the build-id column to rise.
#
#   #219 is the standing reminder that a corpus only disproves what it
#   contains. If you issue or process cards outside the eight networks named
#   above, measure before you upgrade.
#
#   RULESET 2026.08.4, VALIDATOR `luhn+iin+distinct`. A new name, not a
#   redefinition: rows stamped 2026.08.3 record `luhn+distinct` and still replay
#   under Luhn-plus-not-one-repeated-digit, including its acceptance of the runs
#   this version starts rejecting. `foxy explain` on an old row is unchanged.
#   2026.08.1/.2/.3 keep their digests.
#
#   The phone and digest paths are untouched: phone recall stays 168/168, and
#   SHA-256 digests and random UUIDs stay at 0.000% on the phone detector.
#
# 1.10.0 — S9. explain() verifies the ruleset it replays, instead of trusting
# its own registry.
#
# NO WIRE CHANGE, no detector change, no change to what the guard blocks. MINOR
# rather than PATCH because `explain()` gains an outcome and `ExplainResult`
# gains a field — and because 1.9.0 is ALREADY PUBLISHED from a commit that does
# not contain this fix. PyPI refuses a re-upload of a released version, so a
# correction to a shipped release needs a number of its own. See pyproject.toml's
# note on the same trap costing 1.8.0 its testbed.
#
#   #220 — explain() now VERIFIES the ruleset rather than only naming it.
#     A guarded row records ruleset_version AND ruleset_hash, written together
#     so the second can check the first. explain() loaded the definition by
#     version NAME ALONE and never compared the digest, so `ruleset.load()`
#     returned whatever the local module happened to contain — a hand-edit, a
#     partial upgrade, a backported patch — and the replay described rules that
#     never ran while presenting itself as authoritative.
#
#     It now re-hashes the loaded definition and REFUSES on a disagreement, with
#     a new status `ruleset_mismatch`: same version name, different rules.
#     Distinct from `unknown_ruleset` (this build does not carry the version)
#     and from `hash_mismatch` (which is about the PROMPT).
#
#     ExplainResult gains `ruleset_verified`, which is THREE-STATE and not a
#     bool: True (checked, agreed), False (checked, DISAGREED), None (the check
#     did not run — the row records no digest, or explain returned before
#     reaching it). `foxy explain` renders the three distinctly, because "your
#     registry was altered" and "the check never ran" are not the same news.
#
#     ⚠ WHAT IT ASSERTS, EXACTLY: that the frozen DEFINITION — patterns, flags,
#     validator NAMES, policy map, reasons — is the one the row was written
#     against. It does NOT cover the validator IMPLEMENTATIONS those names point
#     at, which are live code in introspect.py and which no row records a digest
#     of. The field's own docstring says so, and the message says "definition",
#     never "ruleset", for that reason.
#
#     A row naming a version but recording NO hash is not refused: the version
#     is known and the commitment matched, so the replay is still the best
#     available answer. No shipped SDK produces that shape — both keys landed
#     together in 1.7.0 and provenance() returns both or neither — which the
#     message says out loud.
#
#     The hash was already emitted, already allowlisted by the backend, already
#     surviving into /v1/logs/export, already parsed into a result field.
#     Reading it was the one step missing.
#
#     ⚠ The registry's "a published ruleset is IMMUTABLE" rule was enforced by a
#     comment until now. 2026.08.3 was regenerated in place three times during
#     1.9.0's review — defensible only while it was unpublished. This is the
#     check that makes the rule observable after the tag.
#
# 1.9.0 — S8. Four defects where the guard said something that was not true.
#
# MINOR, and every item below is a BEHAVIOUR CHANGE rather than a bug fix in the
# invisible sense. Read them before upgrading a deployment that runs
# mode="block" or mode="redact"; mode="observe" (the default) is untouched.
#
#   #215 — pii._PHONE_RE / pii._CARD_CANDIDATE_RE OVER-BLOCKED.
#     Their lookarounds excluded an adjacent DIGIT but not an adjacent LETTER or
#     HYPHEN, so a digit run inside an identifier read as personal data:
#     `sk-ABCDEF0123456789ABCDEFGH`, a bare UUID, a commit sha, and 15.3% of real
#     SHA-256 digests all reported `phone` (0.45% also cleared Luhn as
#     `credit_card`). Under hipaa/gdpr in mode="block" each REFUSED A LEGITIMATE
#     PROMPT before the model call. The lookarounds now require a token boundary.
#
#     THE TWO DETECTORS TAKE DIFFERENT BOUNDARIES, and that is measured rather
#     than tidy. PHONE excludes an adjacent letter OR HYPHEN, because the bare
#     UUID carries a 12-digit run between hyphens that letters alone do not kill.
#     CARD excludes an adjacent LETTER ONLY, because excluding the hyphen there
#     missed 108 of the 540 obligation shapes — a fifth of them, and 72 more
#     than 1.8.0 missed — including `card-4111111111111111` and
#     `4111-1111-1111-1111-visa`. For a compliance product a missed PAN is
#     worse than a spurious label on an identifier.
#
#     The card candidate DOES chain across a UUID's hyphens (`[ \-]?` is a
#     separator, so `0000-0000-0000-0000` is one 16-digit run) and Luhn accepts
#     `0000000000000000`, so a NIL UUID reported credit_card. Two structural
#     facts fix that, each placed where it belongs:
#       * a card number does not start with 0 (ISO/IEC 7812 assigns MII 0 to
#         ISO/TC 68) — in the PATTERN's leading [1-9], because applied to the
#         assembled digit string it swept a stray preceding zero into the
#         candidate and lost the PAN outright ("ref 0 4111111111111111");
#       * a card number is not one repeated digit, and NEITHER detector accepts
#         an all-zero run — in the validators. NOT "not one repeated digit" for
#         the phone: 888-888-8888 and +7 777 777 7777 are dialable, and a
#         uniform-digit rule refused all 60 shapes built from genuinely
#         dialable repeated-digit numbers.
#     Together they take the zero-heavy identifier class from 2 849 in 10 057
#     to 2, with card and phone detection IDENTICAL to 1.8.0 — the same SETS,
#     asserted as set differences in both directions rather than as counts.
#     (Identical, not complete: 1.8.0 missed 36 of the 540 card shapes and this
#     release misses the same 36. See SDK #219.)
#     ⚠ THE COST: a PHONE glued directly to a hyphen with no separating space
#     ("Tel-4155550134") is no longer detected; a CARD glued to a LETTER
#     ("4111111111111111x") is not either, and 1.8.0 did not detect that one
#     either. 5 random UUIDs in 20 000 still read as credit_card, against
#     33 in 20 000 for 1.8.0 — a residue, not a claim of zero. A card redaction
#     also stops eating the space OR HYPHEN that follows the number.
#
#     ⚠ THIS BOUNDARY LOST REAL DETECTIONS IN THREE CONSECUTIVE REVIEW ROUNDS.
#     The recurrence was the defect, not any single loss: each round assembled
#     its corpus AFTER choosing the rule. sdk/tests/fixtures/identifier_corpora.py
#     is now one checked-in obligation set carrying BOTH directions, and every
#     future change to either detector is measured against it before a rule is
#     chosen. Read that file's header before touching either detector.
#
#   #216 — mode="redact" NOW BLOCKS when a finding survives its own redaction.
#     The guard stamped decision="redacted" without ever checking that the
#     finding had gone, so a rule redaction could not act on — a Presidio match,
#     a match spanning a structured prompt's JSON envelope, a value in a
#     non-string field — produced a ledger row claiming an enforcement action
#     that did not occur while the content reached the model. The redacted prompt
#     is now RE-EVALUATED (with the [REDACTED:…] markers neutralised), and
#     anything still matching raises FoxyPolicyBlocked with a `blocked`
#     event_type rather than a `redacted` one carrying a blocked decision.
#
#     PER FINDING, NEVER PER BYTE. "Did the text change?" is satisfied by a
#     neighbouring redaction that worked: an SSN scrubbed beside a Presidio-only
#     date of birth changes bytes, and the date of birth still goes. That is the
#     same false claim, narrower.
#     ⚠ A deployment on mode="redact" with the [pii] extra installed will see
#     prompts refused that used to go through. That is the point: they were going
#     through with the finding intact. Cost: one extra policy evaluation on the
#     guarded redact path — never on a clean prompt, never under observe.
#
#   #217 — a redaction marker no longer matches its own rule.
#     `injection.jailbreak` became `[REDACTED:jailbreak]`, which that rule's
#     pattern matches, so a customer re-checking their own redacted prompt was
#     told the finding was still there. Its marker is now
#     `[REDACTED:prompt_injection]`; the other eight prompt rules are unchanged.
#     Redaction is now a fixed point for every rule.
#
#   #218 — secret.private_key redacts the WHOLE PEM BLOCK.
#     It matched the "-----BEGIN … PRIVATE KEY-----" header alone, so redaction
#     removed the header and DELIVERED THE KEY BODY to the model. The span now
#     runs header → footer, or header → end of text when there is no footer.
#     Detection is unchanged; what a redaction removes is not.
#
# Ships ruleset 2026.08.3 — three patterns moved (#215's two detectors and
# #218's rule, the last recorded on both the prompt and response sides), the
# rule IDS are unchanged, and 2026.08.2 stays in the registry forever so rows
# naming it still replay against the rules that produced them. #217 changed a
# substitution string, which determines no rule id and is therefore outside what
# the ruleset hash covers; its guard is
# tests/test_policy_truth_1_9_0.py::test_217_every_marker_is_inert_under_every_rule.
#
# Proven against CHECKED-IN COPIES of the 1.8.0 policy and pii modules
# (sdk/tests/fixtures/), not against goldens written on the branch: every input
# that changed verdict is enumerated, and everything else is asserted identical
# across eight policy tags. The chain's data_blob
# (org_id|prompt_hash|response_hash|token_count|policy_tag|seq) is untouched, so
# nothing here can move a hash.
#
# 1.8.0 — S5. check() and explain() become public API.
#
#   check(prompt, policy=...)  -> CheckResult. "Would this trip anything?"
#   explain(prompt, event_id=..., export=..., commitment_key=...) -> ExplainResult
#   foxy check "..." --policy hipaa --json
#   foxy explain --event-id <uuid> --export logs.json --prompt-file p.txt
#
# MINOR: new public API, nothing existing changes. Until now the decorator was
# the only entry point — policy.evaluate was reachable but private, absent from
# __all__, and returned an internal dataclass — so there was no supported way to
# ask "would this prompt be blocked?" without wrapping a function.
#
# THE TWO HALVES HAVE OPPOSITE CONTENT RULES, ON PURPOSE. check() is
# content-blind: labels only, never the text, and it needs no API key, no
# network and no spool. explain() SHOWS the matched spans, because it answers
# "prove it was a real breach" on the customer's own machine against text they
# supplied — but those spans are stdout only, and ExplainResult.as_dict() omits
# them unless explicitly asked. See introspect.py's module docstring.
#
# explain() replays the row's OWN frozen ruleset, and says "I cannot" plainly in
# the three cases it must: a salted row with no sidecar salt, a row minted by a
# newer ruleset, and a row predating provenance entirely.
#
# CheckResult is a NEW type rather than the internal PolicyDecision — see its
# docstring for why.
#
# 1.7.0 — S4. Ruleset provenance. A guarded row now carries ruleset_version
# and ruleset_hash inside event_metadata, naming the FROZEN rule definitions that
# produced its policy_rules ids — so an auditor can establish what
# `injection.ignore_previous` meant on the day it matched instead of taking our
# word for it. Frozen, not current: rulesets/ holds one never-edited module per
# published version, and ruleset.drift() fails the suite if a rule is edited
# without minting a new one.
#
# MINOR because the wire gains fields. It rides INSIDE event_metadata, which has
# been chain-bound since V2, so it is tamper-evident with no new top-level field
# and no chain_version bump; old rows are untouched and still verify (proven
# through the standalone verifier against a mixed export, not asserted).
#
# ⚠ THE BACKEND HALF MUST BE DEPLOYED FIRST. event_metadata is validated against
# a strict allowlist per REQUEST, so an SDK sending these keys to a backend that
# does not know them loses the WHOLE BATCH to a 422. This SDK degrades rather
# than fail — on that specific rejection it retries once without the keys and
# records `foxy_degraded` on the spool receipt — but that is a safety net for
# self-hosted and lagging deployments, not a substitute for the ordering.
#
# Clean observe rows are byte-for-byte unchanged: provenance rides only with the
# policy_rules it explains.
#
# Ships ruleset 2026.08.2. 2026.08.1 could not explain the response_scan.*
# coverage ids that rows stamped with it already carried — an id naming a
# version that does not describe it is the failure the registry exists to
# prevent, and it landed on the ids that report MISSING COVERAGE. Both versions
# stay in the registry; frozen modules are never edited.
#
# ruleset_version/ruleset_hash are RESERVED in event_metadata: passing either is
# warned once and dropped, so they always mean "the SDK computed this".
#
# 1.6.0 — #166/#167. The policy map is ADDITIVE and hipaa_basic is a real tag.
# Injection + secret checks now run under EVERY tag instead of being replaced by
# the domain sweep, and hipaa_basic/gdpr_basic alias onto hipaa/gdpr. Before
# this, our own quickstart tag was not in the map at all: it fell through to the
# default and ran ZERO PHI detection, while the row it shipped was labelled
# hipaa_basic and the Compliance Passport grouped its statistics by that label.
#
# MINOR, and it is a behaviour change on purpose: under block/redact a hipaa or
# gdpr prompt carrying an injection pattern or a credential is now stopped or
# scrubbed where it previously passed, so a redact-mode model call can receive
# different text than it did on 1.5.x. observe mode is untouched — the preflight
# guard never runs there. Breach counts do not rise from the new pii_signals
# labels: only enforcement rows gain them, and evaluate_enforcement never reads
# that field. policy_tag is recorded verbatim; only the CHECKS resolve through
# the alias, so no historical row changes meaning.
#
# 1.5.0 — #158. mode="redact" now examines the RESPONSE for PII. A redact row's
# pii_signals is the union of what fired on the prompt and what the full sweep
# finds; before this the sweep was skipped on exactly those rows, so PII the
# model returned went unrecorded — in the one mode chosen because PII matters.
#
# MINOR because the emitted payload changes for a whole mode, and pii_signals is
# chain material, so rows recorded from here on cover labels earlier ones did
# not. NOT because breach counts move: they do not. A redacted row is graded by
# policy_engine.evaluate_enforcement, which never reads pii_signals, on both the
# chained local verdict and the graded one. Measured, not assumed — see
# test_a_redacted_rows_pii_signals_do_not_make_it_a_breach.
#
# 1.4.0 — response scanning (OWASP LLM05). MINOR, not patch: there is new public
# API (FoxyResponseBlocked, the response_scan setting, FOXY_RESPONSE_SCAN) and a
# new exception type an application can now see. The DEFAULT is detect-only, so
# nothing an existing caller receives changes and nothing new raises unless the
# deployment opts in — but "you can now configure a new exception into your call
# path" is a feature, and a patch release must not carry one.
#
# It also emits one NEW event_type, `response_blocked`, when response_scan=block
# withholds a response and nothing reached the caller. Against a backend older
# than that change the row still ingests — event_type is charset-validated, not
# enumerated — but is graded by the judge as an ordinary interaction instead of
# taking the deterministic enforcement path, and the Compliance Passport does not
# count it. Degraded, never broken, and only for a deployment that opted into
# blocking. Nothing is emitted under the default.
__version__ = "1.25.0"
# THE TWO REFUSALS ARE EXPORTED BECAUSE THE README TELLS YOU TO CATCH THEM BY
# TYPE, and until now it named types the package root did not have. A customer
# reading "it reaches your code as an AuditRequiredError" wrote
# `except AuditRequiredError` and got a NameError — from a paragraph about
# failing closed, in the handler meant to catch a missing-evidence alarm. The
# reference documented the gap ("not re-exported") instead of closing it, which
# records the defect without fixing it.
#
# Both are the SAME kind of thing as FoxyPolicyBlocked and FoxyResponseBlocked,
# which have always been here: an exception a caller is expected to handle,
# raised by the supported surface. `SpoolFull` is what `audit_required=True`
# turns into an `AuditRequiredError` about a row that genuinely was not stored,
# so a caller distinguishing "refused, never spooled" from "spooled, no receipt
# yet" needs both names, from one import.
#
# iris-b1b rework 3 · W4 · AND A THIRD, FOR THE SAME REASON. The README tells a
# caller that `endpoint=` in code "raises `InsecureEndpointError`", and at
# a610c7a `from foxy_audit import InsecureEndpointError` was an ImportError —
# the gap closed above, reopened by #413.
#
# L59 (foxy-extras plans/features-2027/f1-inspector.md, 6.7 A1.5) · AND `inspector`, for
# `foxy.inspector.report()`. Loaded on first use by `__getattr__` below, so `import
# foxy_audit` loads nothing more and `foxy doctor`, `check` and `spool` pay nothing (R19).
# Never `inspect`: in `__all__`, a customer's `from foxy_audit import *` would replace
# the standard library's `inspect` in their module (Step 0, item 3).
__all__ = ["AuditRequiredError", "CheckResult", "ExplainResult", "FoxyClient",
           "FoxyConfig", "FoxyPolicyBlocked", "FoxyResponseBlocked",
           "InsecureEndpointError", "SpoolFull", "audit", "check", "explain",
           "inspector", "__version__"]


def __getattr__(name: str):
    if name == "inspector":
        import importlib
        return importlib.import_module(".inspector", __name__)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

# Module-level convenience: a lazily-created client configured from the
# environment (FOXY_API_KEY / FOXY_BACKEND_URL), so `from foxy_audit import audit`
# works without explicitly constructing a client.
_default_client = None


def _client() -> FoxyClient:
    global _default_client
    if _default_client is None:
        _default_client = FoxyClient()
    return _default_client


def audit(policy: str = "default", agent: str | None = None, mode: str | None = None):
    """Decorator bound to the default environment-configured client.

    ``mode`` selects the preflight behaviour ("observe"|"block"|"redact");
    when omitted it follows the client's configured mode (FOXY_MODE)."""
    return _client().audit(policy, agent=agent, mode=mode)
