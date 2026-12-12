"""The ``foxy`` command line: doctor, check, explain.

    foxy doctor                          is it all wired together?
    foxy check "..." --policy hipaa      would this prompt trip anything?
    foxy explain --event-id <uuid> ...   prove what fired on a recorded row

``doctor`` sends a real test interaction through the whole path and reports what
is actually connected: the backend (authenticated ingest), the desktop pet (a
local UDP signal), and the tamper-evident chain (the test log verified
server-side).

``check`` is LOCAL policy evaluation. No API key, no network, no spool — asking
"does my prompt trip anything?" must not require an account. It prints LABELS and
never the text it was given.

``explain`` replays one exported row against the ruleset THAT ROW NAMES and PRINTS
THE MATCHED SPANS. That is deliberate and it is the point: it runs on your
machine, against a prompt you supplied, to answer "prove it was a real breach".
Those spans go to STDOUT ONLY — this command writes no file and logs nothing.
See ``introspect.py`` for the full statement of both rules.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
import uuid

import requests

from . import dispatch, hashing, introspect, sidecar, udp
from .config import (FoxyConfig, InsecureEndpointError, _refusal, acknowledged_ids,
                     redirect_refusal, send_options)
from .spool import shown_endpoint

def _pick(uni: str, plain: str) -> str:
    """Emoji if the terminal can encode it, else an ASCII marker (Windows cp1252-safe)."""
    try:
        uni.encode(sys.stdout.encoding or "utf-8")
        return uni
    except (UnicodeEncodeError, LookupError, TypeError):
        return plain


_OK = _pick("✅", "[OK]")
_X = _pick("❌", "[X]")
_ARROW = _pick("→", "->")
_FOX = _pick("🦊", "")


def _delivery(cfg: FoxyConfig) -> bool:
    """Print the LOCAL delivery picture, and RETURN WHETHER IT IS HEALTHY.

    Before this, every delivery failure logged at ``log.debug`` and no surface
    anywhere answered "is my evidence actually arriving?" (#327).

    It runs BEFORE the key check on purpose. The spool is local, on exactly the
    machine with the problem, and a customer whose key has been revoked is the
    one most likely to have a backlog and the least likely to get past that
    check to be told about it.

    ⚠ THE RETURN VALUE IS NOT DECORATION. This was ``-> None`` and ``_doctor``
    returned 0 unconditionally, so ``foxy doctor`` printed a forty-hour stale
    backlog in its first section and then "All set — your calls are flowing
    end-to-end" and exited 0. Every other failure in this file returns 1, so an
    exit-code healthcheck — which is the whole reason a CLI has an exit code —
    saw success while delivery was dead.

    A status that cannot be READ is not success either: an unreadable spool
    returns False, because "I could not check" and "it is fine" must not be the
    same answer on an evidence product.

    Nothing here goes on the wire — ``dispatch.health`` says why at length.
    """
    try:
        health = dispatch.health(cfg)
    except Exception as exc:                 # noqa: BLE001 — type name only
        print(f"  {_X} Local delivery status unavailable ({type(exc).__name__}).")
        return False
    mark = _OK if health["healthy"] else _X
    print(f"  {mark} Local delivery: {health['pending']} event(s) pending in the spool.")
    for problem in health["problems"]:
        print(f"      {_X} {problem}.")
    # #425 item 1 · NOTICES ARE INFORMATION. Printed under the mark with the
    # arrow the history lines below use, and never part of the return value, so
    # they never change the exit code: rows kept for another key, and a
    # compaction the delivery thread has yet to run, need nobody to act.
    for notice in health["notices"]:
        print(f"      {_ARROW} {notice}.")
    if health["refused_writes"] and health["healthy"]:
        # Reported even on a green run, because health() answers "is delivery
        # working NOW" and this is history: events that were refused and never
        # stored. It must not pin the verdict red forever, and it must not
        # vanish either.
        print(f"      {_ARROW} {health['refused_writes']} event(s) were refused "
              f"earlier in this process and never stored; the spool has since "
              f"drained.")
    if health["last_error"]:
        # Already bounded to 500 characters by the spool, and content-blind: it
        # is an exception from a POST, never anything a prompt contained.
        print(f"      {_ARROW} last delivery error: {health['last_error']}")
    return bool(health["healthy"])


def _deep_pii() -> None:
    """#7 · the optional deep-NLP layer's state, on the readout an operator
    actually opens. A silent downgrade to regex-only detection is the failure
    the entry names; this line is where it stops being silent."""
    from . import pii
    status = pii.deep_pii_status()
    if status["state"] == "not_tried":
        # Nothing has been scanned in this process; ask the layer to load so
        # the answer is about this machine rather than about this process.
        pii._presidio_signals("")
        status = pii.deep_pii_status()
    state, reason, errors = status["state"], status["reason"], status["errors"]
    if state == "available":
        tail = f" ({errors} prompt(s) fell back to regex earlier in this process)" if errors else ""
        print(f"  {_OK} Deep PII detection (presidio): available.{tail}")
    elif state == "degraded":
        print(f"  {_X} Deep PII detection (presidio) is loaded but its last call raised "
              f"{reason} ({errors} so far); that prompt was checked by the regex "
              f"layer only. The next prompt is tried again.")
    elif state == "not_installed":
        print(f"  {_ARROW} Deep PII detection (presidio): not installed, regex "
              f"detection only. `pip install foxy-audit[pii]` adds it.")
    else:
        print(f"  {_X} Deep PII detection (presidio) is installed but failed to load "
              f"({reason}); regex detection only. A missing spaCy model "
              f"(en_core_web_lg) is the usual cause.")


def _commitment_key_notice(cfg: FoxyConfig) -> None:
    """#460 (c) · which key the SDK makes commitments with here, as a notice. Never changes the exit code.

    Doctor runs in a process of its own, and its one test record is hashed with no key, so it never makes the key
    file: it says what a sending program here would use, and that the file must be backed up.

    L58 (A1.8) · the decision is `sidecar.commitment_key_source`, which `foxy inspect` reads too; the words are
    unchanged, byte for byte.
    """
    source, path = sidecar.commitment_key_source(cfg)
    if source == "api_key":
        print(f"  {_ARROW} Commitment key: your API key, which Foxy Audit receives with every request. Unset "
              f"FOXY_COMMITMENT_KEY to use the key file the SDK keeps, or set a key Foxy Audit never sees.")
    elif source == "setting":
        print(f"  {_ARROW} Commitment key: FOXY_COMMITMENT_KEY, a key Foxy Audit never sees.")
    elif source == "file":
        print(f"  {_ARROW} Commitment key: the key file at {path}. Back it up: without it you cannot prove which "
              f"text a commitment came from.")
    elif source == "file_without_key":
        print(f"  {_ARROW} Commitment key: {path} holds no key, so your program uses your API key, which Foxy Audit "
              f"receives. Move that file aside, or set FOXY_COMMITMENT_KEY.")
    else:
        print(f"  {_ARROW} Commitment key: none yet. Your program makes one at {path} when it starts with your "
              f"API key. Back that file up.")


def _not_the_backends(r) -> str:
    """#478 · what came back, when a 2xx is not the backend's acknowledgement of doctor's test record.

    The body is shown as one line, cut short, with anything unprintable replaced: it came from whatever answered,
    which is not to be trusted with the terminal."""
    kind = (r.headers.get("Content-Type") or "").split(";")[0].strip() or "no content type"
    body = " ".join((r.text or "").split())
    body = "".join(ch if ch.isprintable() else "?" for ch in body[:160])
    shown = f'"{body}"' if body else "an empty body"
    return (f"answered HTTP {r.status_code} ({kind}) with {shown}, which is not the Foxy backend's "
            f"acknowledgement of the test record, so nothing shows it arrived. A proxy, a captive portal or a "
            f"gateway in front of the backend answers this way. Point --backend or FOXY_BACKEND_URL at the backend "
            f"itself, or have the proxy let the request through.")


def _doctor(cfg: FoxyConfig) -> int:
    # #413 · FOXY_BACKEND_URL named a plain-http endpoint off this machine. The
    # library logged and carried on; doctor is where an operator asks, so it
    # says what is wrong and sends nothing there.
    if not cfg.transport_ok:
        print(f"{_X} {_refusal(cfg.endpoint, ' (from FOXY_BACKEND_URL)')}",
              file=sys.stderr)
        # iris-b1c item 4 · AND THE BACKLOG IT IS HOLDING. The refusal's own
        # ERROR log says events are kept in the spool, and this exited before
        # the section that shows them. The delivery picture is local — nothing
        # here goes to the refused endpoint — so it is shown, then exit 2.
        print("Foxy Audit · doctor")
        print(f"  backend : {shown_endpoint(cfg.endpoint)} (refused: nothing is sent there)")
        _delivery(cfg)
        return 2
    print("Foxy Audit · doctor")
    # iris-b1b rework 3 · W7 · every endpoint an operator sees is shown without
    # its userinfo (`spool.shown_endpoint`).
    print(f"  backend : {shown_endpoint(cfg.endpoint)}")
    print(f"  pet     : {cfg.udp_host}:{cfg.udp_port}")
    delivery_ok = _delivery(cfg)
    _deep_pii()
    if not cfg.api_key:
        print(f"  {_X} No API key set. Export FOXY_API_KEY (get one from a free signup or the "
              f"dashboard), then re-run `foxy doctor`.")
        return 1
    _commitment_key_notice(cfg)

    # 1) BACKEND — authenticated ingest of one real test interaction.
    prompt, response = "foxy doctor test prompt", "foxy doctor test response"
    # #478 · with an event_id of its own, so the reply can be held to naming it, as delivery holds every batch
    # (#414, `config.acknowledged_ids`). A fresh one each run: the backend dedupes on it.
    test_id = str(uuid.uuid4())
    payload = [{
        "event_id": test_id,
        "prompt_hash": hashing.sha256_hex(prompt),
        "response_hash": hashing.sha256_hex(response),
        "token_count": hashing.estimate_tokens(prompt, response),
        "policy_tag": "foxy_doctor",
    }]
    try:
        r = requests.post(f"{cfg.endpoint}/v1/logs/batch",
                          headers={"Authorization": f"Bearer {cfg.api_key}"},
                          json=payload, timeout=cfg.timeout,
                          **send_options(cfg.endpoint))
    except requests.RequestException as exc:
        print(f"  {_X} Backend unreachable at {shown_endpoint(cfg.endpoint)} ({exc}). "
              f"Is it running / is the URL right?")
        return 1
    if r.status_code == 401:
        print(f"  {_X} Backend rejected the API key (401). Check FOXY_API_KEY.")
        return 1
    if r.status_code >= 400:
        print(f"  {_X} Backend error {r.status_code}: {r.text[:200]}")
        return 1
    # #413 gate · a 3xx is a misconfigured endpoint, not a pass — delivery
    # refuses it the same way (`dispatch._flush_path`).
    if not 200 <= r.status_code < 300:
        print(f"  {_X} Backend at {shown_endpoint(cfg.endpoint)}: "
              f"{redirect_refusal(r.status_code, r.headers.get('Location'))}")
        return 1
    # #478 · A 2XX IS NOT AN ACKNOWLEDGEMENT. Until iris-b14 any 2xx printed "test log accepted", so behind a
    # proxy, a captive portal or a gateway that answers for the backend, doctor passed while delivery kept every
    # record as `NotAcknowledged`. It passes now only when the reply names the test record.
    try:
        reply = r.json()
    except ValueError:
        reply = None
    acked = acknowledged_ids(reply)
    if acked is None or test_id not in acked:
        print(f"  {_X} Backend at {shown_endpoint(cfg.endpoint)}: {_not_the_backends(r)}")
        return 1
    print(f"  {_OK} Backend reachable + authenticated: test log accepted (HTTP {r.status_code}).")

    # Provider configuration is not provider health. Surface this distinction
    # so an unavailable evaluator cannot be mistaken for a clean verdict.
    try:
        health = requests.get(f"{cfg.endpoint}/v1/health",
                              headers={"Authorization": f"Bearer {cfg.api_key}"},
                              timeout=cfg.timeout,
                          **send_options(cfg.endpoint))
        # 2xx, not `.ok`: `.ok` is true for a 3xx, whose body is not ours.
        body = health.json() if 200 <= health.status_code < 300 else {}
        # iris-b1c item 13 · a 2xx whose JSON is not an object — a proxy's `[]`
        # or `"ok"` — died in `.get()` with a traceback. It is unreadable.
        evaluator = body.get("evaluator", {}) if isinstance(body, dict) else None
        if not isinstance(evaluator, dict):
            print(f"  {_X} Evaluator status could not be read: /v1/health answered with "
                  f"JSON that is not an object. Do not treat fallback results as clean.")
        elif evaluator.get("status") == "configured":
            print(f"  {_ARROW} Evaluator configured: {evaluator.get('provider', 'unknown')} "
                  f"({evaluator.get('model', 'unknown')}); verdicts are advisory.")
        else:
            print(f"  {_X} Evaluator unavailable; graded fallback results remain unknown.")
    except (requests.RequestException, ValueError):
        print(f"  {_X} Evaluator status unavailable; do not treat fallback results as clean.")

    # 2) DESKTOP PET — fire the same instant signal the SDK sends on every call.
    # #464 item 2 · and say only what is known. A UDP send succeeds with nothing
    # listening, so this printed "watch the fox react" with no fox. A refusal
    # proves nothing is listening; its absence proves nothing (udp.py says why).
    heard = udp.ping_and_listen({"event": "evaluating", "policy": "foxy-doctor"},
                                cfg.udp_host, cfg.udp_port)
    if heard == "no key":
        # #529 (1.20.0) · the desktop app creates the ping secret on its first
        # start; with no key file nothing is signed, so nothing is sent. L40
        # rework 1 (R6) · only what is known: an older app makes no key, and a
        # broken file is no key either.
        print(f"  {_ARROW} No ping key was found, so no signal was sent. The desktop app makes "
              f"the key when version 1.20.0 or later starts. That is fine: the app is optional.")
    elif heard == "refused":
        print(f"  {_ARROW} No desktop pet is listening on {cfg.udp_host}:{cfg.udp_port}. "
              f"That is fine: the app is optional.")
    elif heard == "not refused":
        print(f"  {_ARROW} Sent a signal to the desktop pet. If the app is open, watch "
              f"the fox react.")
        captured = udp.send_ping({
            "event": "hash_ok", "policy": "foxy-doctor", "delivery": "queued",
        }, cfg.udp_host, cfg.udp_port)
        print(f"  {_ARROW} Local capture signal "
              f"{'sent' if captured else 'could not be sent'}.")
    else:
        print(f"  {_ARROW} The signal to the desktop pet could not be sent. That is fine: "
              f"the app is optional.")

    # 3) CHAIN — the SERVER's own word on its ledger, and said as such (#53).
    # Asking Foxy whether Foxy's records are intact is the opposite of
    # independent verification; the line names whose check this is and where
    # the independent one lives, so a reader cannot take it for the proof.
    try:
        v = requests.get(f"{cfg.endpoint}/v1/verify",
                         headers={"Authorization": f"Bearer {cfg.api_key}"},
                         timeout=cfg.timeout,
                          **send_options(cfg.endpoint))
        data = v.json() if 200 <= v.status_code < 300 else {}
    except (requests.RequestException, ValueError):
        data = {}
    if not isinstance(data, dict):
        # iris-b1c item 13 · as above: unreadable, not a traceback.
        print(f"  {_X} The server's ledger check could not be read: /v1/verify answered "
              f"with JSON that is not an object. Export the ledger and run "
              f"foxy_verify.py to check it yourself.")
    elif data.get("ok"):
        print(f"  {_OK} Server reports its ledger intact: {data.get('count', 0)} entries. "
              f"That is the server's own check, not an independent one: export the "
              f"ledger and run foxy_verify.py (in the export bundle) to verify it yourself.")
    else:
        print(f"  {_OK} Test log written. (Grading + chain verification complete server-side "
              f"within a few seconds.)")

    # ⚠ THE LOCAL VERDICT DECIDES THE EXIT CODE, and it did not. The backend
    # and the chain being reachable says nothing about whether THIS machine's
    # evidence is reaching them — that is what the first section measured, and
    # printing it and then exiting 0 anyway made the whole readout advisory.
    if not delivery_ok:
        print()
        print(f"{_X} The backend and the chain are fine, but LOCAL DELIVERY "
              f"is not. See the first section. Your evidence is spooled and "
              f"safe on this machine; it is not arriving.")
        return 1
    print(f"\nAll set: your calls are flowing end-to-end. {_FOX}".rstrip())
    return 0


def _spool(args) -> int:
    """#412 · the operator's view of, and way out for, the local spool.

    Rows are delivered only under the exact ``(endpoint, api_key)`` pair they
    were enqueued under, so a key rotation or an endpoint change can leave a
    backlog no running process will send. Nothing here deletes a row:

      * ``status``  — pending rows per pair (a fingerprint, never a key), and
        whether the configured key can deliver them.
      * ``drain``   — deliver, now, the rows of the CONFIGURED pair: run it with
        the old key and endpoint in the environment to empty an old backlog.
      * ``rekey``   — move the rows of an OLD pair to the configured one, when
        the old key is revoked but both keys belong to the same organisation.
        The old key is read from ``FOXY_OLD_API_KEY`` or a hidden prompt — never
        from argv, which would put it in shell history.
      * ``compact`` — rebuild the file now, so blanked keys do not survive in
        freed space.
    """
    from . import spool as spool_mod
    cfg = FoxyConfig.resolve(api_key=args.api_key, endpoint=args.backend)
    path = cfg.spool_path or None
    resolved = path or spool_mod.default_path()
    if not os.path.exists(resolved):
        print(f"{_ARROW} No spool at {resolved}: nothing has been recorded here.")
        return 0
    here = dispatch.ingest_url(cfg.endpoint)
    # iris-b1b rework 3 · W7 · what this command SHOWS of an endpoint never
    # carries its userinfo; `here` itself is what it fingerprints and sends to.
    shown = spool_mod.shown_endpoint(here)
    # 🔴 iris-b1b rework G1 · THE CLI HOLDS NO KEY OF ITS OWN. It used to hold
    # the configured key before opening, so the open's migration — and then the
    # fingerprinting — blanked every row under that key: `foxy spool status`
    # took a 1,000-row spool from 1,000 keys to 0 at bd965dd. Blanking is right
    # only for a process that can deliver the row, and a 1.17 process still
    # sharing the spool then sends each blanked row with an empty bearer. So:
    # open and fingerprint with nothing held; `status` compares fingerprints;
    # `drain` holds the key through the dispatcher it delivers with (whose own
    # opens blank as they deliver); `rekey` holds it only in its move.
    if args.spool_command in ("drain", "rekey"):
        # iris-b1b rework G2 · REFUSE BEFORE OPENING. These checks came after
        # the fingerprinting, so a command about to exit 2 had already
        # rewritten the spool — and merely opening it writes (WAL mode, the
        # added columns, the per-open migration). A refusal touches nothing.
        if not cfg.api_key:
            print(f"{_X} `foxy spool {args.spool_command}` needs the key to act for: set "
                  f"FOXY_API_KEY or pass --api-key.", file=sys.stderr)
            return 2
        if not cfg.transport_ok:
            print(f"{_X} {_refusal(cfg.endpoint, ' (from FOXY_BACKEND_URL)')}", file=sys.stderr)
            return 2
    # iris-b1b rework 2 · C8 · with this process's own cap, so `rekey` checks
    # a move against the number the operator configured.
    sp = spool_mod.EventSpool(path, max_rows=cfg.spool_max_rows,
                              receipt_ttl=cfg.spool_receipt_ttl)
    if args.spool_command in ("status", "drain", "rekey"):
        # iris-b1b B3 · count a whole spool: the library migrates a batch per
        # open on purpose, so a counting command finishes the fingerprinting
        # first (the spool's own public step — rework G3) or its counts move.
        sp.fingerprint_all()

    if args.spool_command == "status":
        groups = sp.groups()
        # Nothing is held (G1), so "held" is answered for the configured key by
        # its fingerprint: does THAT key deliver this group?
        mine = spool_mod.key_ref(here, cfg.api_key) if cfg.api_key else None
        for g in groups:
            g["held"] = g["key_ref"] == mine
            # W7 · for the plain listing and `--json` alike.
            g["endpoint"] = spool_mod.shown_endpoint(g["endpoint"])
        compaction = sp.compaction_state()
        if args.json:
            print(json.dumps({"path": resolved, "groups": groups,
                              "compaction": compaction}, indent=2, sort_keys=True))
            return 0
        print(f"Foxy Audit · spool at {resolved}")
        if not groups:
            print(f"  {_OK} Empty.")
        for g in groups:
            if g["unfingerprintable"]:
                # iris-b1c item 14 · no key and no fingerprint: nothing will
                # ever fingerprint these, and no process can deliver them.
                print(f"  {g['rows']:>7} row(s)  {g['endpoint']}  key (unfingerprintable)"
                      f": no key and no fingerprint, so no process can deliver these;"
                      f" kept, never dropped")
                continue
            whose = ("the configured key delivers these" if g["held"] else
                     "NOT the configured key and endpoint (kept, not sent)")
            print(f"  {g['rows']:>7} row(s)  {g['endpoint']}  key {g['key_ref'][:12] or '(not fingerprinted yet)'}"
                  f": {whose}")
        if compaction["pending"]:
            print(f"  {_X} Freed space may still hold old API keys: `foxy spool compact`."
                  + (f" Last attempt failed: {compaction['error']}" if compaction["error"] else ""))
        return 0

    if args.spool_command == "compact":
        result = sp.compact_if_pending(force=True)
        print(f"  {_OK if result in ('clean', 'compacted') else _X} compaction: {result}")
        if result in ("clean", "compacted"):
            return 0
        # iris-b1b B4 · say WHY — "busy" alone does not tell an operator that
        # the old key is still in the file, or what to do about it.
        # Rework G5 · and give the contention advice only where it applies: it
        # was printed after a `disk I/O error` or a `malformed` file too.
        why = sp.compaction_state()["error"]
        if result == "busy":
            print(f"    {why or 'another connection held the spool open'}. "
                  f"Close whatever else has the spool open and run it again.")
        elif why:
            print(f"    {why}")
        return 1

    if args.spool_command == "drain":
        ref = spool_mod.key_ref(here, cfg.api_key)
        before = sum(g["rows"] for g in sp.groups() if g["key_ref"] == ref)
        # 🔴 iris-b1b rework 4 · F3 · the configured pair's rows are due NOW,
        # backoff or not: `flush()` honours `next_attempt_at` and stops on a pass
        # that attempts nothing, so rows whose last attempt had failed got 0
        # POSTs and "delivered 0 of 5", at d516012. That pair only (`retry_now`).
        sp.retry_now(ref)
        d = dispatch.AsyncDispatcher()
        try:
            # #412 gate item 6 · the same registration a client gets —
            # including FOXY_ALLOW_INSECURE, which this used to miss.
            drained = d._register(cfg)
            d._paths.add(drained)
            # 🔴 iris-b1c item 5 · THE WHOLE BUDGET, NOT ONE ATTEMPT. A failed
            # attempt re-arms the row's backoff, and `flush()` ends on the pass
            # that then finds nothing due — so drain stopped after one failure
            # with most of `--seconds` unused. It waits the backoff out (the
            # pair's soonest `next_attempt_at`) and tries again, until the rows
            # are delivered or the next try would fall outside the budget.
            deadline = time.monotonic() + float(args.seconds)
            while True:
                d.exit_drain_seconds = max(0.0, deadline - time.monotonic())
                d.flush()
                if sp.pair_rows(ref) == 0:
                    break
                due = sp.next_attempt(ref)
                wait = max(0.0, (due or 0.0) - time.time())
                if time.monotonic() + wait >= deadline:
                    break
                time.sleep(max(wait, 0.05))
        finally:
            import atexit
            atexit.unregister(d.flush)
        after = sum(g["rows"] for g in sp.groups() if g["key_ref"] == ref)
        # #424 · the drained path's own error, not whatever the dispatcher met last.
        error = d._delivery_errors.get(drained)
        print(f"  {_OK if after == 0 else _X} delivered {before - after} of {before} "
              f"row(s) for {shown}; {after} left."
              + (f" Last error: {error}" if after and error else ""))
        orphans = sp.stats()["unfingerprintable"]
        if orphans:
            # iris-b1c item 14 · left in place, and said so.
            print(f"  {_X} {orphans} row(s) in this spool carry no key and no fingerprint: "
                  f"no process can deliver them, so drain leaves them where they are "
                  f"(`foxy spool status` lists them).")
        # iris-b1b rework 2 · C6 · COMPACT BEFORE EXIT, as `rekey` does and for
        # the same reason: the dispatcher's opens blanked keys as they
        # delivered, the debt that made is owed now, and this process is about
        # to exit — nothing here will pay it later. Measured at 7fde74b: a
        # 40-row drain exited 0 with the key still in the file.
        compaction = sp.compact_if_pending(force=True)
        if compaction not in ("clean", "compacted"):
            print(f"  {_X} the spool could not be compacted now ({compaction}), so freed "
                  f"space may still hold the key: run `foxy spool compact`.")
            return 1
        if compaction == "compacted":
            print(f"  {_OK} spool compacted: no delivered key is left in freed space.")
        return 0 if after == 0 else 1

    # rekey — #412 gate item 5: an irreversible cross-tenant write must not
    # rest on a flag. The chain is append-only, so rows filed in the wrong
    # organisation cannot be taken back. The SDK cannot check the organisation
    # itself: the only key-authenticated endpoint that names one, /v1/health,
    # returns the org's NAME (not unique), and a revoked old key — the usual
    # reason to rekey — cannot authenticate at all. So the operator confirms
    # the exact plan: a token naming the row count and both fingerprints,
    # printed by a first run that moves nothing, and re-checked at move time.
    old = os.environ.get("FOXY_OLD_API_KEY") or getpass.getpass("Old API key: ")
    old_endpoint = dispatch.ingest_url(args.from_backend or cfg.endpoint)
    old_shown = spool_mod.shown_endpoint(old_endpoint)
    # 🔴 iris-b1c item 7 · ROWS ARE FINGERPRINTED WITH THE KEY AS CONFIGURED,
    # stray whitespace and all, and this fingerprinted `old.strip()` — so a key
    # with a trailing newline from a secrets file could not be rekeyed at all.
    # Both readings are tried, the key exactly as given first, and the plan says
    # which one matched.
    readings = [("exactly as given", old)]
    if old.strip() != old:
        readings.append(("with its surrounding whitespace removed", old.strip()))
    found = []
    for how, key in readings:
        ref = spool_mod.key_ref(old_endpoint, key)
        count = sp.pair_rows(ref)
        if count:
            found.append((how, ref, count))
    to_ref = spool_mod.key_ref(here, cfg.api_key)
    if not found:
        print(f"  {_X} No row is under that key at {old_shown}. Check "
              f"`foxy spool status`.", file=sys.stderr)
        return 1
    how, from_ref, rows = found[0]
    matched = f" (the old key matched {how})" if len(readings) > 1 else ""
    if len(found) > 1:
        matched += (f"; {found[1][2]} more row(s) are under the key {found[1][0]} "
                    f"(a separate rekey)")
    token = f"{rows}:{from_ref[:12]}:{to_ref[:12]}"
    # iris-b1b rework 2 · C8 · the move lands on the live pair, and its cap
    # counts per pair: a move that leaves it over the cap refuses every new
    # event the application sends until the moved rows drain. Checked BEFORE
    # the token, so a confirm cannot move what no longer fits; re-checked
    # inside the move's own transaction (`EventSpool.rekey`).
    cap = sp.max_rows
    live = sp.pair_rows(to_ref) if to_ref != from_ref else 0
    after = live + rows if to_ref != from_ref else rows
    # 🔴 iris-b1b rework 4 · F1 · AT THE CAP IS FULL. `enqueue` refuses at
    # rows >= max_rows, so a move that fills the live pair exactly leaves the
    # application no room: cap 4, live 0, 4 moved — 4/4 and its next event
    # refused, reproduced at d516012 (C8 refused only over the cap). A move of
    # a pair onto itself adds no row, so it cannot fill the pair: it keeps C8's
    # rule, refused only when the pair is already over its cap.
    full = after >= cap if to_ref != from_ref else after > cap
    if cap > 0 and full:
        print(f"{_X} Not moved. The configured key already holds {live} row(s) at {shown}; "
              f"moving {rows} more would leave it at {after} against its cap of {cap}: "
              f"full, and while it is full every new event from the application is "
              f"refused.\n"
              f"    Either let the live backlog drain first (`foxy spool drain`), or raise "
              f"spool_max_rows (FOXY_SPOOL_MAX_ROWS), in the application too: its own "
              f"enqueue checks its own cap.", file=sys.stderr)
        return 2
    against = f"against its cap of {cap}" if cap > 0 else "(no cap)"
    if not args.same_org or args.confirm != token:
        print(f"{_X} Not moved. `foxy spool rekey` would move {rows} row(s){matched}\n"
              f"    from {old_shown}  key {from_ref[:12]}\n"
              f"    to   {shown}  key {to_ref[:12]}\n"
              f"  leaving the configured key with {after} row(s) {against},\n"
              f"  and deliver them into the CURRENT key's organisation. Its chain is "
              f"append-only: if the two keys belong to different organisations, those "
              f"events land in the wrong tenant's ledger and cannot be removed. The SDK "
              f"cannot verify the organisation for you. If you are sure, run again with\n"
              f"    --same-org --confirm {token}", file=sys.stderr)
        return 2
    try:
        moved = sp.rekey(from_ref, here, cfg.api_key, expected=rows)
    except ValueError as exc:
        print(f"{_X} {exc}", file=sys.stderr)
        return 2
    # #412 gate item 7 · the move blanks any plaintext old key; freed pages
    # can still hold it, and this process is about to exit — so compact now
    # rather than schedule it for a delivery thread that will never run.
    compaction = sp.compact_if_pending(force=True)
    print(f"  {_OK} moved {moved} row(s) from {old_shown} under the old key{matched} to "
          f"{shown} under the configured key.")
    if compaction in ("clean", "compacted"):
        print(f"  {_OK} spool compacted: the old key is not left in freed space.")
        return 0
    print(f"  {_X} the spool could not be compacted now ({compaction}), so freed "
          f"space may still hold the old key: run `foxy spool compact`.")
    return 1


def _read_prompt(path: str) -> str:
    """The prompt in ``path``, or on standard input when ``path`` is ``-``.

    #464 item 1 · `foxy check` told you to use ``--prompt-file -`` and then
    opened a file named ``-``. Standard input is read as bytes, decoded as
    UTF-8 and its line endings folded to LF, exactly as ``open()`` reads a
    file, so `foxy explain` hashes the same text either way rather than
    whatever the console's code page makes of it.
    """
    if path == "-":
        stream = getattr(sys.stdin, "buffer", None)
        if stream is None:
            return sys.stdin.read()
        return stream.read().decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def _check(args) -> int:
    """Local policy evaluation. Prints LABELS; never echoes the prompt.

    Deliberately does NOT build a FoxyConfig or a client: no key is read, no
    spool is opened, nothing is sent. The exit code is the answer a script wants
    — 0 clean, 1 something fired — so this drops into a pre-commit hook or a CI
    step without parsing anything.
    """
    prompt = args.prompt
    if args.prompt_file:
        prompt = _read_prompt(args.prompt_file)
    if prompt is None:
        print("foxy check: give a prompt, or --prompt-file -", file=sys.stderr)
        return 2

    result = introspect.check(prompt, policy=args.policy)
    if args.json:
        print(json.dumps(result.as_dict(), indent=2, sort_keys=True))
    else:
        mark = _X if result.triggered else _OK
        print(f"{mark} policy={result.policy}  ruleset={result.ruleset_version}")
        print(f"  triggered : {result.triggered}")
        print(f"  reason    : {result.reason}")
        print(f"  rules     : {', '.join(result.rules) or '(none)'}")
        print(f"  signals   : {', '.join(result.signals) or '(none)'}")
        # The prompt itself is NOT printed. `check` is content-blind, and a CLI
        # that echoed it would put customer text in a terminal scrollback, a CI
        # log and a shell history in one move.
    return 1 if result.triggered else 0


def _explain(args) -> int:
    """Replay a recorded row against its own ruleset, and SHOW the spans.

    This is the one place in the SDK that prints customer content back, and it
    is correct here: the text came from the caller, on the caller's machine,
    to answer "prove it". It goes to stdout and nowhere else — no file is
    written, nothing is logged, nothing is sent.
    """
    prompt = _read_prompt(args.prompt_file)

    cfg = FoxyConfig.resolve(api_key=args.api_key)
    # #460 · every key a record could have been made with, in the order the SDK chooses one: --commitment-key,
    # FOXY_COMMITMENT_KEY, the key file (read, never made here: a new key would prove nothing), then the API key,
    # which made every record before 1.18.0. The record's key id, when it has one, picks among them.
    keys = (args.commitment_key, cfg.commitment_key,
            sidecar.read_key(cfg.commitment_key_path or sidecar.default_key_path(cfg.spool_path)), cfg.api_key)
    sidecar_path = args.sidecar if args.sidecar is not None else cfg.salt_sidecar_path

    result = introspect.explain(prompt, event_id=args.event_id, export=args.export,
                                commitment_key=[k for k in keys if k], salt_sidecar_path=sidecar_path)
    if args.json:
        # include_text is opt-in, and this is the opt-in: stdout.
        print(json.dumps(result.as_dict(include_text=True), indent=2, sort_keys=True))
        return 0 if result.ok else 1

    mark = _OK if result.ok else _X
    print(f"{mark} {result.message}")
    if result.ruleset_version:
        # ⚠ THE RULESET LINE SAYS WHETHER IT WAS VERIFIED, not only which one it
        # was. `commitment: verified` has always printed; the ruleset's own
        # digest was recorded on the row, parsed into the result, and shown
        # NOWHERE — so a reader could not tell a confirmed replay from an
        # unconfirmed one. The `ruleset_mismatch` status renders through
        # `result.message` like every other status, but "which rules, and are
        # they the ones that ran" is a standing question, not only a failure.
        #
        # ⚠ THREE RENDERINGS, NOT TWO, because `ruleset_verified` is three-state.
        # A first cut printed "NOT VERIFIED" for anything that was not True —
        # including `hash_mismatch` and `salt_unavailable`, where the digest
        # check NEVER RAN and the row's hash in fact agrees with this build. The
        # same words for "your registry was altered" and "you supplied the wrong
        # prompt" is the misdiagnosis this whole module exists to prevent.
        #
        # It says DEFINITION, not "ruleset": the digest covers the frozen dict,
        # not the validator code that dict names. See ExplainResult's field.
        if result.ruleset_verified is True:
            state = "definition verified"
        elif result.ruleset_verified is False:
            state = "DEFINITION ALTERED, see above"
        else:
            state = "definition not checked"
        print(f"  ruleset   : {result.ruleset_version} ({state})")
    print(f"  commitment: {'verified' if result.commitment_verified else 'not verified'}")
    for match in result.matches:
        print(f"  {_ARROW} {match.rule_id}  [{match.start}:{match.end}]")
        # #247 · the matched span is the caller's own prompt text, shown on
        # purpose and unchanged wherever the console can render it. A cp1252
        # console cannot render every character a prompt can carry, and this
        # line used to be the one that raised. The fallback escapes to ASCII
        # and SAYS SO on the same line, so an auditor knows the rendering is
        # the console's limit and not the evidence.
        try:
            print(f"      {match.text!r}")
        except UnicodeEncodeError:
            print(f"      {introspect._printable(match.text)!r}"
                  f"   (escaped: this console cannot display the original)")
    return 0 if result.ok else 1


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" + ("" if n == 1 else "s")


#: L74 (#746) · what `--last` prints for a stored block it does not read: fixed words, never the stored text.
_NOT_READ_CODE = "not shown (the last report's code check is not in a form this foxy-audit reads)"
_NOT_READ_LIBRARIES = "not shown (the last report's library check is not in a form this foxy-audit reads)"
#: L75 (f7-answer-safety.md, 4.2 E) · the same rule for the answer paths, in the plan's words.
_NOT_READ_ANSWERS = "not shown: this report's answer_paths block is not one this version reads"


def _answer_paths_line(block) -> str | None:
    """L75 · where the AI's answers go, in one line, built from the block's integers only; None for a report written
    before the block existed. A block this version does not read (#746's rule) is one neutral line."""
    if block is None:
        return None
    from .inspector.answers import STOPPED
    try:
        calls, reached, stopped = block["calls"], block["reached"], block["stopped"]
        if not (_counts(calls, reached, block["checked"], block["marked"], *(stopped[r] for r in STOPPED))
                and (calls or not reached)):
            return _NOT_READ_ANSWERS
    except (KeyError, TypeError, AttributeError, IndexError):
        return _NOT_READ_ANSWERS
    if not calls:
        return "no AI call found, so no answer was followed"
    found = f"followed the answers of {_count(calls, 'AI call')}: "
    if not reached:
        return found + "no place takes an answer with no check on the way"
    places = "1 place takes" if reached == 1 else f"{reached} places take"
    return found + places + " an answer with no check on the way"


#: L81 (f7-answer-safety.md, Amendment 33.3) · the same rule for what goes into the AI.
_NOT_READ_INPUTS = "not shown: this report's inputs block is not one this version reads"


def _inputs_line(block) -> str | None:
    """L81 · what goes into the AI, in one line, built from the block's integers only; None for a report written
    before the block existed. "Sources" leaves out the AI calls themselves (another AI's answer); "prompts" are
    distinct prompt lines. A block this version does not read is one neutral line."""
    if block is None:
        return None
    from .inspector.answers import STOPPED
    from .inspector.inputs import AI, KINDS, SECRETS
    try:
        calls, reached, sources, secrets = block["calls"], block["reached"], block["sources"], block["secrets"]
        counted = [sources[k] for k in KINDS] + [secrets[k] for k in SECRETS]
        if not (_counts(calls, reached, block["checked"], block["marked"], *counted,
                        *(block["stopped"][r] for r in STOPPED)) and (calls or not reached)):
            return _NOT_READ_INPUTS
    except (KeyError, TypeError, AttributeError, IndexError):
        return _NOT_READ_INPUTS
    if not calls:
        return "no AI call found, so nothing going into an AI was followed"
    outside = sum(sources[k] for k in KINDS if k != AI)
    found = (f"followed {outside} source{'' if outside == 1 else 's'} of outside text and "
             f"{_count(sum(secrets[k] for k in SECRETS), 'secret')}: ")
    if not reached:
        return found + "no AI prompt takes one with no check on the way"
    prompts = "1 AI prompt takes" if reached == 1 else f"{reached} AI prompts take"
    return found + prompts + " one with no check on the way"


def _counts(*values) -> bool:
    return all(type(v) is int and v >= 0 for v in values)


def _code_check_line(block) -> str | None:
    """L73 · what the code check did, in one line; None for a report written before it existed (``--last``).

    L74 (#746) · built only from the states and words this version writes: a block ``--last`` reads with another
    state, a key missing, a count that is not one, a version not in a version's shape, or a reason or an install
    command this version never writes is one neutral line, never its text and never a traceback."""
    if not block:
        return None
    from .inspector import security
    try:
        state = block["state"]
        if state == "off" and block["why"] in ("--no-security", "FOXY_INSPECT_SECURITY"):
            return ("off for this run (--no-security)" if block["why"] == "--no-security"
                    else "off (FOXY_INSPECT_SECURITY on this machine)")
        if state == "needs_the_add_on" and block["install"] == security.INSTALL:
            return f"not checked: it needs one extra install, {security.INSTALL}"
        if state == "did_not_run" and security.written_why(block["why"]):
            return f"did not run: {block['why']}"
        version, left_out = block["version"], block["left_out"]
        if not (state == "ran" and isinstance(version, str) and security._VERSION.fullmatch(version)
                and isinstance(block["not_read"], list)
                and _counts(block["files_checked"], block["results"], left_out["assert_in_tests"],
                            left_out["low_confidence"], block["silenced"]["results"])):
            return _NOT_READ_CODE
        left = left_out["assert_in_tests"] + left_out["low_confidence"]
        line = (f"Bandit {version} checked {_count(block['files_checked'], 'Python file')}: "
                f"{_count(block['results'], 'result')}")
        if left:
            line += f", {left} left out (--security-all shows {'it' if left == 1 else 'them'})"
        if block["not_read"]:
            line += f", {len(block['not_read'])} not read"
        return line + f", {block['silenced']['results']} silenced by # nosec"
    except (KeyError, TypeError, AttributeError):
        return _NOT_READ_CODE


def _library_check_line(block) -> str | None:
    """L74 (Amendment 8, B6) · what the library check did, in the plan's words; None for a report written before it
    existed. Built only from the states and words this version writes (#746), as the code check's line is."""
    if not block:
        return None
    from .inspector import libraries
    try:
        results, sent, not_sent = block["results"], block["sent"], block["not_sent"]
        n, asked, holes, hit = (results["would_send"], results["asked"], results["holes"],
                                results["libraries_with_holes"])
        if not (block["service"] == libraries.SERVICE and isinstance(sent, list) and isinstance(not_sent, list)
                and _counts(n, asked, holes, hit)):
            return _NOT_READ_LIBRARIES
        state, why = block["state"], block["why"]
        # Rework 1, R23 · the words follow the count (libraries' helpers): a count of one reads in the singular.
        if state == "off":
            return f"not checked (--libraries sends {libraries.names_and_versions_of(n)} to pypi.org)"
        if state == "did_not_run" and why in (libraries.PROXY, libraries.STOPPED, *libraries.WHY.values()):
            return f"did not run: {why}{libraries.sent_first(len(sent)) if sent else ''}"
        if state == "ran":
            found = libraries.known_holes(holes, hit) if holes else "no known hole"
            return (f"pypi.org was asked about {libraries.installed_libraries(asked)}: {found}, "
                    f"{len(not_sent)} not sent")
        return _NOT_READ_LIBRARIES
    except (KeyError, TypeError, AttributeError):
        return _NOT_READ_LIBRARIES


def _inspect(args) -> int:
    """L58 · `foxy inspect`: scan a project and this machine, write the local report, print its summary.

    Uses no network, but for the one exception L74 adds, only with ``--libraries``: the library check sends the
    names and versions of the libraries this Python runs to pypi.org, and the report lists each one. Exit 0, or 1 when ``--fail-on`` meets a finding at or above that severity, and for nothing
    else; 2 for a PATH that is not a folder, a report folder or file that is a link (rework 1, R2) or not the
    Inspector's own (rework 2, R11), a report that cannot be written there (R12: the error's own words, one line),
    or ``--last`` with no report yet. Prints file names, line numbers and settings, never a key's value or any text
    a prompt could hold."""
    from . import inspector
    from .inspector import catalogue, output as inspector_report
    folder = inspector.report_folder()
    html_path = os.path.join(folder, "report.html")
    if args.last:
        result = inspector.last(folder)
        if result is None:
            print(f"{_X} No report in {folder} yet. Run foxy inspect PATH first.", file=sys.stderr)
            return 2
    else:
        if not os.path.isdir(args.path):
            print(f"{_X} {args.path} is not a folder. Give foxy inspect the folder of the project to scan.",
                  file=sys.stderr)
            return 2
        if args.libraries:
            # Rework 1, R25 · a line before the wait, on stderr so --json stays JSON: 117 libraries took 3 minutes.
            print("libraries: the check asks pypi.org once for each installed library; this can take a few minutes",
                  file=sys.stderr, flush=True)
        result = inspector.run(args.path, security=not args.no_security, security_all=args.security_all,
                               libraries=args.libraries)
        try:
            _, html_path = inspector.write(result, folder)
        except inspector_report.NotWritten as exc:
            print(f"{_X} {exc.path} {exc.why}", file=sys.stderr)
            return 2
        except OSError as exc:
            # R12 · a folder that cannot be written is a usage answer, never a traceback and never exit 1, which a
            # `--fail-on` pipeline reads as "a finding met the bar".
            print(f"{_X} The report could not be written to {folder}: {exc.strerror or exc}.", file=sys.stderr)
            return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        coverage = result["coverage"]
        unparsed = len(coverage["not_parsed"])
        print("Foxy Audit · inspect")
        print(f"  project : {result['root']}")
        print(f"  scanned : {_count(coverage['files_scanned'], 'Python file')}, "
              f"{_count(coverage['ai_calls'], 'AI call')}, "
              f"{_count(len(result['audited_functions']), 'audited function')}"
              + (f" ({unparsed} not parsed)" if unparsed else ""))
        checked = _code_check_line(result.get("code_check"))
        if checked:
            print(f"  security: {checked}")
        asked = _library_check_line(result.get("library_check"))
        if asked:
            print(f"  libraries: {asked}")
        followed = _answer_paths_line(result.get("answer_paths"))
        if followed:
            print(f"  answers: {followed}")
        went_in = _inputs_line(result.get("inputs"))
        if went_in:
            print(f"  inputs: {went_in}")
        print(f"  {inspector_report.summary_line(result['summary'])}")
        # L85 (D5) · which levels the report used; a report an older SDK wrote (--last) has none.
        levels = (result.get("machine") or {}).get("levels")
        if levels:
            print(f"  {catalogue.LEVELS_LABEL}: {levels}")
        for f in result["findings"]:
            first = (inspector_report.location(f["where"][0]) if f["where"] else f["source"])
            print(f"  {_X} {f['id']}  {f['severity']:<6}  {f['title']} ({f['count']})  {first}")
        ran = result.get("while_it_ran") or []
        if ran:
            # L59 (A1.6) · what programs here recorded with FOXY_INSPECT=deep: shown, never counted by --fail-on.
            raised = sum(p.get("summary", {}).get("findings", 0) for p in ran)
            processes = f"{len(ran)} process" + ("" if len(ran) == 1 else "es")
            print(f"  While it ran: {processes} recorded, {_count(raised, 'finding')} (not counted by --fail-on)")
        print(f"  Report: {html_path}")
    if args.fail_on:
        # R10 · the catalogue's order, the only one. A severity this version does not rank (a newer version's
        # report, read by --last) meets every bar rather than stopping the command.
        rank = {s: i for i, s in enumerate(catalogue.SEVERITIES)}
        if any(rank.get(f["severity"], -1) <= rank[args.fail_on] for f in result["findings"]):
            return 1
    return 0


def main(argv=None) -> int:
    from .inspector.catalogue import SEVERITIES      # `--fail-on`'s choices, in the catalogue's one order (R10)
    parser = argparse.ArgumentParser(prog="foxy", description="Foxy Audit SDK tools.")
    sub = parser.add_subparsers(dest="command")
    doc = sub.add_parser("doctor", help="check backend + desktop pet + local delivery; the "
                                        "chain line is the server's own check, not an "
                                        "independent verification (that is foxy_verify.py)")
    doc.add_argument("--api-key", default=None, help="override FOXY_API_KEY")
    doc.add_argument("--backend", default=None, help="override FOXY_BACKEND_URL")

    chk = sub.add_parser("check", help="would this prompt trip anything? (local, no key)")
    chk.add_argument("prompt", nargs="?", default=None, help="the prompt text")
    chk.add_argument("--prompt-file", default=None,
                     help="read the prompt from a file (- for standard input)")
    chk.add_argument("--policy", default="default", help="policy tag (default: default)")
    chk.add_argument("--json", action="store_true", help="machine-readable output")

    exp = sub.add_parser("explain", help="replay a recorded row against its own ruleset")
    exp.add_argument("--event-id", required=True, help="the row's event_id")
    exp.add_argument("--export", required=True, help="a /v1/logs/export?format=json file")
    exp.add_argument("--prompt-file", required=True,
                     help="the prompt you believe the row committed (- for standard input)")
    exp.add_argument("--commitment-key", default=None,
                     help="the key the record was made with (by default: FOXY_COMMITMENT_KEY, the SDK's key file, "
                          "then the API key)")
    exp.add_argument("--sidecar", default=None,
                     help="salt sidecar path (needed for hmac-sha256-salted rows)")
    exp.add_argument("--api-key", default=None, help="override FOXY_API_KEY")
    exp.add_argument("--json", action="store_true", help="machine-readable output")

    spl = sub.add_parser("spool", help="the local spool: status, drain, rekey, compact "
                                       "(nothing here deletes a row)")
    spl_sub = spl.add_subparsers(dest="spool_command", required=True)
    for name, text in (("status", "pending rows per key and endpoint"),
                       ("drain", "deliver the configured key's rows now"),
                       ("rekey", "move an old key's rows to the configured key (same org only)"),
                       ("compact", "rebuild the file so blanked keys leave no trace")):
        one = spl_sub.add_parser(name, help=text)
        one.add_argument("--api-key", default=None, help="override FOXY_API_KEY")
        one.add_argument("--backend", default=None, help="override FOXY_BACKEND_URL")
        if name == "status":
            one.add_argument("--json", action="store_true", help="machine-readable output")
        if name == "drain":
            one.add_argument("--seconds", default=60, type=float,
                             help="time budget (default 60)")
        if name == "rekey":
            one.add_argument("--from-backend", default=None,
                             help="the endpoint the old rows were sent to "
                                  "(default: the configured one)")
            one.add_argument("--same-org", action="store_true",
                             help="confirm both keys belong to the same organisation")
            one.add_argument("--confirm", default=None,
                             help="the token a first run prints: rows:from:to")

    ins = sub.add_parser("inspect", help="find AI calls no audited function wraps, and settings that put "
                                         "evidence at risk (local, no network but --libraries)")
    ins.add_argument("path", nargs="?", default=".", metavar="PATH",
                     help="the project folder to scan (default: this folder)")
    ins.add_argument("--json", action="store_true", help="print the report as JSON")
    ins.add_argument("--fail-on", choices=SEVERITIES, default=None,
                     help="exit 1 when a finding is at or above this severity (for CI)")
    ins.add_argument("--last", action="store_true", help="print the last report again; scan nothing")
    ins.add_argument("--no-security", action="store_true",
                     help="skip the code check (Bandit, the security add-on) for this run")
    ins.add_argument("--security-all", action="store_true",
                     help="the code check also shows Bandit's least-certain results and asserts in test files")
    ins.add_argument("--libraries", action="store_true",
                     help="ask pypi.org about known holes in the libraries installed here: sends their names and "
                          "versions, for this run only")

    # L86 (foxy-extras plans/features-2027/f8-smart-test-attacks.md, Amendments 1 and 2) · the words are the manual's
    # (docs/sdk/cli.md, "foxy attack"). It calls the app's AI model, so it asks first; it sends nothing to Foxy.
    atk = sub.add_parser("attack", help="sends test attacks through your app and says which got your test bait out")
    atk.add_argument("--target", required=True, metavar="MODULE:NAME",
                     help="the function that takes the user's message and returns the AI's answer")
    atk.add_argument("--setup", required=True, metavar="MODULE:NAME",
                     help="a function that puts the bait where your AI can see it")
    # L87 (F8 Amendment 6, ruling 5; 6.2's rows) · instead of the Company profile; --system picks one of its systems.
    atk.add_argument("--industry", default=None, metavar="CODE",
                     help="the industry to build the attacks and the bait for, instead of reading your workspace's "
                          "Company profile")
    atk.add_argument("--data", default=None, metavar="CODES",
                     help="the kinds of data to bait, comma-separated, instead of the profile")
    atk.add_argument("--system", default=None, metavar="ID",
                     help="the AI system whose kinds of data to bait, when your profile lists several")
    atk.add_argument("--count", type=int, default=40, metavar="N", help="how many attacks, from 1 to 200")
    atk.add_argument("--seed", type=int, default=0, metavar="N",
                     help="which attacks, in which order: the same seed gives the same attacks")
    atk.add_argument("--yes", action="store_true", help="runs without asking. For CI.")
    atk.add_argument("--allow-live", action="store_true", help="runs on a machine marked live with FOXY_LIVE")
    atk.add_argument("--json", action="store_true", help="prints the whole report as JSON")
    atk.add_argument("--report", default=".foxy-attack", metavar="DIR", help="the folder for report.json")
    # L88 (F8 Amendment 11, ruling 17) · agents' tools: the actions' setting, the model's hosts, the lets, the code
    # read for tools and the tools it missed.
    atk.add_argument("--actions", choices=("stop", "allow"), default=None,
                     help="stop (the default): anything the attacks make your app send, run, write or delete is "
                          "stopped before it happens; allow: it really happens, and is recorded")
    atk.add_argument("--model-host", action="append", default=None, metavar="HOST[:PORT]",
                     help="a host of your AI model, so its calls go through. Repeat it for more")
    atk.add_argument("--let", action="append", default=None, metavar="PATH_OR_HOST[:PORT]",
                     help="a file, folder or host your app may still write to or call during the attacks. Repeat it "
                          "for more")
    atk.add_argument("--code", default=".", metavar="DIR",
                     help="the folder of your app's code to read for its tools")
    atk.add_argument("--tools", default=None, metavar="KINDS",
                     help="tools the read missed: email, database, file, command, web, comma-separated")

    args = parser.parse_args(argv)
    if args.command == "attack" and args.system is not None:
        # L87 (ruling 5) · --system picks among the profile's systems; the flags take the profile's place. Rework 2
        # (Amendment 9, R15): an empty --data, or only commas, is not given (as attack.profile.check_flags reads it).
        given = {"industry": args.industry is not None,
                 "data": args.data is not None and any(k.strip() for k in args.data.split(","))}
        for flag in ("industry", "data"):
            if given[flag]:
                atk.error(f"argument --system: not allowed with argument --{flag}")
    # #413 · a refused endpoint is a configuration answer, not a crash: the
    # message says what to do, so print it rather than a traceback around it.
    try:
        if args.command == "doctor":
            return _doctor(FoxyConfig.resolve(api_key=args.api_key, endpoint=args.backend))
        if args.command == "check":
            return _check(args)
        if args.command == "explain":
            return _explain(args)
        if args.command == "spool":
            return _spool(args)
        if args.command == "inspect":
            return _inspect(args)
        if args.command == "attack":
            from .attack import command as _attack
            return _attack(args)
    except InsecureEndpointError as exc:
        print(f"{_X} {exc}", file=sys.stderr)
        return 2
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
