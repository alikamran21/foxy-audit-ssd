"""Durable, retrying background delivery for metadata-only events."""

from __future__ import annotations

import atexit
import json
import logging
import os
import queue
import re
import threading
import time
from collections import defaultdict

import requests

from .config import (EndpointRedirected, FoxyConfig, InsecureEndpointError, NotAcknowledged, acknowledged_ids,
                     not_acknowledged,
                     _refusal, key_may_go,
                     redirect_refusal, send_options)
from . import ruleset
from .spool import (EventSpool, SpoolFull, default_path, hold_key, key_ref,
                    normal_endpoint, shown_endpoint, shown_text)

#: #412 · how often the delivery thread asks each spool whether it owes a
#: compaction. The ask is one small read; the compaction itself is rate-limited
#: per file by `spool.COMPACT_RETRY_SECONDS`.
COMPACT_CHECK_SECONDS = 60.0

#: iris-b1c item 2 · the least time between a dispatcher's first delivery pass
#: and its first compaction check. The check used to fire on that very first
#: pass (`_next_compact_check = 0.0`), so an upgraded spool's VACUUM held the
#: write lock ~1.5 s at the 100k cap while the application's first `submit`s
#: waited — and the hourly rate limit then deferred the next one while the
#: per-open migration was still blanking rows. The first check also waits for
#: that migration (`EventSpool.migration_pending`).
COMPACT_FIRST_DELAY_SECONDS = 60.0

log = logging.getLogger("foxy_audit")

#: How long the delivery loop may make NO PROGRESS before it is treated as
#: wedged and replaced (#327).
#:
#: ``_ensure_worker`` restarted on ``is_alive()``, which is true for a thread
#: blocked forever inside the loop body. The block is not hypothetical: every
#: spool connection carries ``timeout=30.0`` plus ``PRAGMA busy_timeout=30000``,
#: so a contended file stalls ~30 s per connection, per path, per iteration —
#: and a stuck one stalls for the life of the process, silently, with the
#: restart that exists to rescue it looking at a live thread and returning.
#:
#: ⚠ THE THRESHOLD IS A TRADE AND THIS IS WHICH WAY IT LEANS. Nothing outside
#: the thread can tell "hung" from "slower than the threshold", so the number
#: buys a false-positive rate against a detection delay. 120 seconds is four
#: consecutive full busy-timeout stalls: comfortably past anything a merely
#: contended spool does, and still two minutes rather than never. It scales with
#: ``flush_interval`` because a dispatcher configured to sleep longer between
#: passes legitimately beats less often.
#:
#: The cost of being wrong is deliberately small: a superseded thread retires
#: itself at its next iteration (see ``_run``), so a false positive costs one
#: extra thread until whatever it was waiting on returns, not one per detection
#: forever.
WEDGE_AFTER_SECONDS = 120.0
_WEDGE_INTERVALS = 60

#: Ceiling on the wedge-threshold multiplier. See ``_ensure_worker``.
#:
#: ⚠ WITHOUT THIS, THE FIX REINTRODUCES THE PREDICATE IT EXISTS TO CLOSE. If
#: whatever wedged the first thread is still there — a spool file locked by
#: another process, a filesystem that has stopped answering — the replacement
#: wedges too, and a flat threshold then starts one more thread every
#: ``wedge_after`` for as long as the condition lasts. That is ~30 threads an
#: hour, forever, which is a new unbounded resource introduced by a fix for
#: unboundedness.
#:
#: So a replacement that never got past its FIRST loop iteration doubles the
#: threshold, and one that ran and only later stopped resets it. Replacements
#: land at 120 s, 240 s, 480 s … capped at an hour: still self-healing, now
#: logarithmic in the length of the outage rather than linear.
_WEDGE_BACKOFF_MAX = 30

#: A pending event older than this is reported as a problem by ``health()``.
#: The retry backoff caps at 300 s, so an hour is a dozen-plus retry cycles: a
#: row still undelivered by then is not "in flight", it is stuck.
STALE_BACKLOG_SECONDS = 3600.0

#: Bound on how long the ``atexit`` flush keeps draining. See ``flush``.
EXIT_DRAIN_SECONDS = 5.0

#: The read timeout on one delivery POST. THE UNIT OF "ONE IN-FLIGHT REQUEST",
#: which is the residue both bounded waits in this module state rather than
#: round away — ``flush()``'s drain and ``submit(wait=True)``'s receipt wait.
#:
#: Named rather than repeated as a literal because those two bounds are only
#: honest if they mean the same ten seconds ``_post`` actually uses. A POST
#: already on the wire cannot be recalled, so a budget can bound when the LAST
#: request starts and nothing more.
POST_TIMEOUT_SECONDS = 10.0

#: THE ``wait=True`` CONTRACT, since #337. A caller's budget is honoured to the
#: second unless the row it waits on is RESERVED BY A LIVE HOLDER — a delivery
#: thread of this process that is alive, a ``wait=True`` caller of this
#: process, or a flusher in another process that still exists — in which case
#: the wait runs on until that holder's lease EXPIRES. The holder refreshes its
#: lease between the POSTs of one pass (``EventSpool.extend_lease``), so a pass
#: that is genuinely delivering keeps the waiter waiting, and one that acks,
#: retries or dies releases it within one lease period
#: (``spool.DEFAULT_LEASE_SECONDS``). The old bound — the budget plus ONE
#: in-flight request — was false whenever one pass held the lease across a
#: refusal loop or the degrade ladder, and it vouched for this dispatcher's
#: current thread rather than for whoever held the row.

#: A full spool warns at most this often. The condition is per-event and would
#: otherwise put one line per audited call into the host's log; the exact count
#: is in ``health()``, which is the surface built to be asked.
_SPOOL_FULL_WARN_EVERY = 60.0


def _now() -> float:
    """The monotonic clock every wedge decision reads. A SEAM, on purpose.

    Wedging is measured as a duration, so its guards would otherwise have to be
    written as real sleeps with a margin — and a margin that holds on an idle
    developer machine is exactly the guard that fails on a loaded CI runner and
    gets marked flaky. One of these did precisely that: green fifteen times
    alone, red once inside the full suite.

    Monotonic rather than wall-clock because an NTP step backwards would
    otherwise read as a thread that has been silent for hours.
    """
    return time.monotonic()


def _debug(message: str, *args) -> None:
    """``log.debug`` that cannot itself kill the delivery loop.

    Two of the ``log.debug`` calls in ``_run`` ARE the exception handlers, so a
    raise inside one escapes the ``try`` it belongs to and stops delivery for
    the life of the process — in the one loop written to survive everything
    else, and by the line that exists only to report that something went wrong.

    ⚠ NARROWER THAN IT LOOKS, AND WORTH SAYING SO. ``logging`` catches a
    HANDLER's exceptions itself, so a closed file or a dead console is already
    covered upstream. What is not covered is a ``Filter`` that raises, a
    ``LoggerAdapter``, a custom logger class, or a bad ``%``-argument — and
    those are exactly what a long-running host process installs. Cheap
    insurance, in the place where the loss is total.
    """
    try:
        log.debug(message, *args)
    except Exception:                        # noqa: BLE001 — nothing here may raise
        pass


def _endpoint(cfg: FoxyConfig) -> str:
    return ingest_url(cfg.endpoint)


def ingest_url(endpoint: str) -> str:
    """The batch-ingest URL for a configured endpoint (what a row stores)."""
    base = endpoint.rstrip("/")
    for suffix in ("/v1/logs/batch", "/v1/logs", "/logs/batch", "/logs"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
            break
    return f"{base}/v1/logs/batch"


class AsyncDispatcher:
    def __init__(self, batch_size: int = 10, flush_interval: float = 1.0) -> None:
        self._q: "queue.Queue[tuple[FoxyConfig, str]]" = queue.Queue()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.batch_size = batch_size
        self.flush_interval = flush_interval
        self._shutdown = False
        self._paths: set[str | None] = set()
        # Per-path spool settings, learned from the configs that pass through
        # `submit`/`resume`. `_flush_spool` and `health` only ever have a PATH,
        # so without this the flush side would open every spool with the default
        # bounds and quietly ignore a customer's configured ones.
        #
        # One small entry per distinct spool path — the same cardinality as
        # `_paths`, and never iterated, so a stale entry costs a dict slot
        # rather than the sqlite connection per flush that `_paths` accumulation
        # cost (test_the_shared_dispatcher_does_not_hoard_dead_spool_paths).
        self._spool_settings: dict[str | None, dict] = {}
        # PROGRESS, not liveness (#327). Monotonic, because a wedge is measured
        # as a duration and the wall clock can step backwards under NTP.
        # 0.0 means "no worker has ever started", which is not a wedge.
        self._heartbeat = 0.0
        self._beats = 0
        self._beats_at_last_start = 0
        self._wedge_backoff = 1
        self._generation = 0
        self._starts = 0
        self._wedged_restarts = 0
        self.wedge_after = max(WEDGE_AFTER_SECONDS, _WEDGE_INTERVALS * flush_interval)
        self.exit_drain_seconds = EXIT_DRAIN_SECONDS
        self._refused_writes = 0
        # None, not 0.0 (#327 gate). `_now()` is seconds since boot, so 0.0 is
        # a REAL time — and any process starting within the warning interval of
        # boot compared against it, found the gap too small, and dropped its
        # first spool-full warning entirely. The early return does not advance
        # the timestamp either, so nothing self-corrected. A sentinel has to be
        # a value the clock cannot produce.
        self._last_full_warning: float | None = None
        # #424 · DELIVERY's error, PER SPOOL PATH, the way `_compaction_errors`
        # is. One process-wide value let `health(cfg_B)` print spool A's failure
        # as B's, and let B's next ack erase A's reason.
        self._delivery_errors: dict[str | None, str] = {}
        # #424 · a pass that failed OUTSIDE any one path — the `_run` catch — has
        # no path to be filed under. It is the delivery LOOP's own error, and
        # `health()` names it as that, never as a spool's.
        self._loop_error: str | None = None
        # iris-b1b rework 3 · W5 · a compaction that could not even be tried,
        # per path — kept apart from `_delivery_errors`, which are DELIVERY's.
        self._compaction_errors: dict[str | None, str] = {}
        # #413 · ingest URLs a config deliberately allowed over plain http
        # (FOXY_ALLOW_INSECURE). Every other plain-http, non-loopback endpoint
        # is refused again at SEND time — see `_flush_path`.
        self._insecure_ok: set[str] = set()
        self._next_compact_check = 0.0
        # iris-b1c item 2 · set by the first `_compact` call — the delivery
        # thread's first pass — to that moment plus COMPACT_FIRST_DELAY_SECONDS.
        self._compact_not_before: float | None = None
        # #412 gate item 3 · the connection a compaction is running on, so
        # `flush()` can interrupt it. None when nothing is compacting.
        self._compacting = None
        atexit.register(self.flush)

    def _spool_for(self, path: str | None) -> EventSpool:
        return EventSpool(path, **self._spool_settings.get(path, {}))

    def _is_wedged(self) -> bool:
        """IS THE DELIVERY LOOP STUCK? A question about delivery.

        Alive, but not round the loop within ``wedge_after``. Separate from
        ``is_alive()`` because those answer different questions and only this
        one is about delivery: a thread blocked in ``sqlite3`` or in a socket
        read is as alive as a thread doing its job.

        ⚠ NO BACKOFF HERE, AND THAT SEPARATION IS THE POINT. This was one
        predicate shared with the replacement decision, so the rate-limiter that
        stops a permanent wedge from spawning threads also SILENCED THE READOUT:
        at the backoff cap, a thread 600 seconds stale reported
        ``wedged: False, healthy: True, problems: []``. The fix for one defect
        was suppressing the report of another.

        "Should a replacement start now?" is a question about rate and is
        allowed to answer "not yet". "Is the thread stuck?" is a question about
        fact, and must never be rate-limited — least of all on the surface whose
        whole job is to answer it.
        """
        beat = self._heartbeat
        if not beat:
            return False                     # never started; nothing to rescue
        return (_now() - beat) > self.wedge_after

    def _due_for_replacement(self) -> bool:
        """SHOULD A REPLACEMENT START NOW? A question about rate.

        Wedged, and enough time has passed to try again. The backoff lives here
        and nowhere else; :meth:`_is_wedged` says why that boundary matters.

        ⚠ THIS GATES ITS OWN RESET, WHICH IS WHY THE RESET CANNOT LIVE IN
        ``_ensure_worker``. Multiplying by ``_wedge_backoff`` here means an
        inflated multiplier withholds the very replacement decision that used
        to be the only place lowering it — so a worker that ran healthily for
        an hour and then wedged waited out the PREVIOUS outage's multiplier,
        up to an hour at the cap, and ``health()`` explained the delay by
        saying "the last one also stalled before its first pass" about a thread
        that had beaten thousands of times. ``_run`` now resets on observed
        progress instead, which is the fact the multiplier is about.
        """
        beat = self._heartbeat
        if not beat:
            return False
        return (_now() - beat) > self.wedge_after * self._wedge_backoff

    def _healthy_worker(self) -> bool:
        return (self._thread is not None and self._thread.is_alive()
                and not self._due_for_replacement())

    def _holder(self, generation=None) -> str:
        """The lease holder id a pass writes: ``"<pid>:<generation>"`` for a
        delivery thread, ``"<pid>:caller"`` for a ``wait=True`` caller's own
        pass. #337 · what ``leased_by`` records, and what
        :meth:`_holder_alive` reads back."""
        return f"{os.getpid()}:{'caller' if generation is None else generation}"

    def _holder_alive(self, holder: str) -> bool:
        """Is the process/thread that wrote this holder id still delivering?

        #337 · the wait used to vouch for THIS dispatcher's current thread while
        the lease could be held by a superseded thread, or by another process
        sharing the spool file — the case the lease was built for. Now the
        answer is about the holder named on the row: a thread of this process is
        alive when it is the current generation and healthy; a caller of this
        process is alive while the process is; another process is alive while
        its pid exists. An unparseable or empty holder (a row leased by a build
        before ``leased_by``) is nobody: the honest budget applies.
        """
        pid, _, who = holder.partition(":")
        if not pid.isdigit() or not who:
            return False
        if int(pid) == os.getpid():
            if who == "caller":
                return True
            return (who.isdigit() and int(who) == self._generation
                    and self._healthy_worker())
        return _pid_alive(int(pid))

    def _ensure_worker(self) -> None:
        if self._healthy_worker():
            return
        with self._lock:
            if self._healthy_worker():
                return
            wedged = self._thread is not None and self._thread.is_alive()
            if wedged:
                self._wedged_restarts += 1
                # DID THE OUTGOING THREAD EVER GET ANYWHERE? `_run` beats once
                # at the top of its first iteration before touching anything, so
                # "> 1" is the line between "ran, then stopped" — a transient,
                # retry at the base threshold — and "started and immediately
                # blocked", which says the obstacle is still there and a fast
                # replacement will meet it too.
                # Ordinarily already 1 by now — `_run` clears it at its
                # second beat — so this is the same verdict reached from the
                # other side, and it stays because it is the branch that says
                # what the ELSE is contrasted with.
                if self._beats - self._beats_at_last_start > 1:
                    self._wedge_backoff = 1
                else:
                    self._wedge_backoff = min(self._wedge_backoff * 2,
                                              _WEDGE_BACKOFF_MAX)
                log.warning(
                    "foxy-audit: the delivery thread has made no progress for "
                    "%.0fs and is being replaced. Events already spooled are "
                    "durable and will be retried by the replacement; nothing "
                    "has been lost. Run `foxy doctor` for the backlog.",
                    _now() - self._heartbeat)
            self._shutdown = False
            # BUMPED BEFORE THE THREAD STARTS, so the outgoing one sees a
            # generation that is not its own at its very next iteration and
            # retires. Without it a false wedge leaks a thread permanently.
            self._generation += 1
            self._starts += 1
            # Give the newcomer a clean slate, so it is not judged on the
            # silence of the thread it is replacing.
            self._heartbeat = _now()
            self._beats_at_last_start = self._beats
            self._thread = threading.Thread(
                target=self._run, args=(self._generation,),
                name=f"foxy-audit-async-dispatch-{self._generation}", daemon=True)
            self._thread.start()
            # ⚠ THE OLD THREAD IS NOT JOINED. It is a daemon and dies with the
            # process. Joining it here would block the caller's next audited
            # call for as long as the wedge lasts — the failure being fixed,
            # relocated onto the hot path.

    def _register(self, cfg: FoxyConfig) -> str | None:
        """Everything this dispatcher must know to deliver for ``cfg``.

        ONE place, because three callers need exactly the same facts and the
        #412/#413 gate found a caller that had only some of them: ``foxy spool
        drain`` built a dispatcher that never learned about
        ``FOXY_ALLOW_INSECURE``, so every group of an opted-in endpoint was
        refused, each refusal burning an attempt and writing the SDK's own
        refusal into ``last_error`` — the command meant to unstick a spool
        stuck it harder. Returns the spool path."""
        if cfg.api_key:
            hold_key(_endpoint(cfg), cfg.api_key)
        if cfg.allow_insecure:
            self._insecure_ok.add(normal_endpoint(_endpoint(cfg)))
        path = cfg.spool_path or None
        self._spool_settings[path] = {"max_rows": cfg.spool_max_rows,
                                      "receipt_ttl": cfg.spool_receipt_ttl}
        return path

    def submit(self, cfg: FoxyConfig, payload: dict, wait: bool = False):
        path = self._register(cfg)
        spool = self._spool_for(path)
        try:
            enriched = spool.enqueue(_endpoint(cfg), cfg.api_key, payload)
        except SpoolFull as exc:
            # REFUSED, NOT LOST, AND NOT SILENT. Registering the path and waking
            # the worker first: a full spool is a backlog that is not draining,
            # and the one thing that can fix it is delivery running.
            self._refused_writes += 1
            self._paths.add(path)
            self._ensure_worker()
            self._warn_spool_full(exc)
            raise
        self._paths.add(path)
        self._ensure_worker()
        self._q.put((cfg, enriched["event_id"]))
        if wait:
            # iris-b1c item 8 · A REFUSED ENDPOINT IS KNOWN NOW. Under
            # `audit_required` the wait below ran its whole `timeout` for a
            # receipt that no send path would ever let happen (FOXY_BACKEND_URL
            # named plain http off this machine), and only then raised. The event
            # is spooled exactly as before and the caller gets the same
            # `AuditRequiredError` it chose (`client` turns this into it) — only
            # without the wait. The code door raises at build time and never
            # gets here; without `audit_required` nothing changes (R3b).
            if not cfg.transport_ok:
                raise InsecureEndpointError(_refusal(cfg.endpoint, " (from FOXY_BACKEND_URL)"))
            return self._wait_for_receipt(spool, enriched, cfg.timeout, path)
        return {"status": "queued", "event_id": enriched["event_id"],
                "client_seq": enriched["client_seq"]}

    def _wait_for_receipt(self, spool: EventSpool, enriched: dict,
                          timeout: float, path: str | None) -> dict:
        """Block until this event's receipt lands. The ``audit_required`` path.

        🔴 #333 — A SLOW BUT PERFECTLY HEALTHY BACKEND RAISED HERE, and for a
        fail-closed customer ``client.log_interaction`` turns that into
        ``AuditRequiredError``: an evidence alarm about evidence that was in
        flight and landed seconds later.

        The cause is the lease, one layer down. This loop drives
        ``_flush_spool`` on the CALLER's thread, and the ``_q.put`` above wakes
        the delivery worker at the same instant — so the worker ordinarily wins
        the race for the row, ``due()`` reserves it for thirty seconds, and
        every pass this loop makes finds NOTHING due for the very event it is
        waiting on. It then polled a receipt that only the other thread could
        write, ran out of budget, and reported a timeout about a POST that was
        still open. Measured against a 7 s backend with ``cfg.timeout`` 5 s:
        1.14.0 returned the receipt at 7.1 s, 1.15.0 raised at 5.1 s and the
        worker acked the same event 2 s later.

        ⚠ THE FIX IS NOT ``ignore_lease``. Dropping the reservation here is
        what 1.14.0 effectively did, and it re-opens the double-send the lease
        exists to close: two flushers POST the same row, the backend
        deduplicates on ``event_id``, and the loser writes the resulting
        "id already used" into ``last_error`` — the line ``foxy doctor`` shows
        an operator as THE reason delivery is failing. A race we caused,
        manufacturing the error message we then display.

        So the wait WAITS instead. Past the budget, if the row is still
        reserved by a holder that is alive, the receipt is coming from
        somewhere and this loop keeps polling for it — and the bound is the
        LEASE'S OWN EXPIRY (#337). The holder refreshes its lease between the
        POSTs of one pass, so a pass that is genuinely delivering keeps the
        waiter waiting, and one that acks, retries or dies releases it within
        one lease period. The old bound, "the budget plus one in-flight
        request", was false whenever a pass held the lease across a refusal
        loop or the degrade ladder, and it vouched for this dispatcher's
        current thread rather than for whoever held the row.

        ⚠ BOTH HALVES OF "RESERVED BY A LIVE HOLDER" ARE LOAD-BEARING, and
        each on its own is the wrong answer:

          * the lease alone would also extend for a row whose holder has
            DIED — the lease outlives its holder by design, up to thirty
            seconds — so a wedged worker would buy every waiting caller more
            silence, on top of a budget they chose.
          * a live holder alone would extend for a row that is merely
            BACKING OFF after a real failure, which is exactly the row a
            fail-closed caller should be told about at the budget. ``retry``
            clears the lease when it writes the backoff, so the lease is what
            tells those two apart.

        "Alive" is asked of the holder the row names (``leased_by``): this
        process's current healthy worker, a ``wait=True`` caller of this
        process, or another process that still exists. The extension is
        re-tested every pass rather than granted once: the instant the holder
        acks, retries, dies or lets the lease lapse, the next iteration stops
        and the timeout is honest again.
        """
        event_id = enriched["event_id"]
        deadline = _now() + max(1.0, timeout)
        # #337 · (d) THE CALLER'S OWN PASS CARRIES THE CALLER'S DEADLINE. It
        # used to run with none, claiming up to batch_size rows for the whole
        # path and walking a 422 retry ladder on the customer's request thread
        # for minutes while the docs promised "budget plus one request".
        holder = self._holder()
        while True:
            self._flush_spool({path}, deadline=deadline, holder=holder)
            receipt = spool.receipt(event_id)
            if receipt is not None:
                return receipt
            now = _now()
            if now >= deadline:
                # #337 · (a) PAST THE BUDGET, THE LEASE IS THE BOUND. Extend
                # only while the row is reserved AND its holder is alive, and
                # never beyond the lease's own expiry: a holder that is
                # delivering refreshes the lease between POSTs (b), one that
                # acked, retried or died lets it lapse. (c) "alive" is asked of
                # the HOLDER the row names, not of this dispatcher's thread.
                lease = spool.lease_of(event_id)
                if lease is None:
                    break
                remaining, lease_holder = lease
                if remaining <= 0 or not self._holder_alive(lease_holder):
                    break
            time.sleep(0.05)
        # ⚠ ONE MORE LOOK BEFORE RAISING. Past the budget the loop reads the
        # receipt and then the lease; a holder that acks BETWEEN those two reads
        # deletes the row, so lease_of() answers None — "nobody holds it" — and
        # the loop would raise about a receipt that is on disk: #333's false
        # AuditRequiredError, re-introduced by the lease-bounded exit. The
        # receipt is the answer whenever it exists, so it is checked last.
        receipt = spool.receipt(event_id)
        if receipt is not None:
            return receipt
        raise TimeoutError("Foxy Audit server receipt was not received")

    def resume(self, cfg: FoxyConfig) -> None:
        """Wake delivery for a client even when no new event has arrived yet."""
        # #412 · the spool no longer carries keys, so rows left by a previous
        # process are deliverable only once a process configured with their
        # `(endpoint, api_key)` holds it again. This is that moment.
        path = self._register(cfg)
        # #424 · A NEW CLIENT FOR THIS PATH IS ITS RECONFIGURE, so the path's
        # readout starts fresh: the previous configuration's in-process error
        # says nothing about this one. Here, not in `_register`, which also runs
        # on every `submit` — a reset there would erase a failure on the next
        # audited call. The rows keep the reason `spool.retry` wrote on them,
        # which `health()` still reads as its fallback.
        self._delivery_errors.pop(path, None)
        self._paths.add(path)
        self._ensure_worker()

    def _warn_spool_full(self, exc: SpoolFull) -> None:
        """One warning per minute, however many events are being refused.

        The condition is per-event, so an unguarded warning would put a line in
        the host's log for every audited call for as long as the backend is
        down — which is how a real signal becomes noise someone filters out.
        `health()` carries the exact count for anyone who asks.
        """
        now = _now()
        if (self._last_full_warning is not None
                and now - self._last_full_warning < _SPOOL_FULL_WARN_EVERY):
            return
        self._last_full_warning = now
        log.warning(
            "foxy-audit: the spool at %s is FULL (%d rows, cap %d) and events "
            "are being REFUSED rather than stored. Nothing already spooled has "
            "been discarded: evidence is never evicted to make room. %d event(s) "
            "refused so far. Delivery is not draining: run `foxy doctor`.",
            exc.path, exc.rows, exc.cap, self._refused_writes)

    def _run(self, generation: int | None = None) -> None:
        # HOW FAR THIS THREAD ITSELF HAS GOT. Local rather than read off
        # `_beats`, which is process-wide and which a newer generation moves.
        beats_here = 0
        while not self._shutdown or not self._q.empty():
            # SUPERSEDED — retire. A wedge cannot be told from mere slowness
            # from outside, so a false positive has to cost one extra thread
            # until it unblocks rather than one permanent thread per detection,
            # each still opening every spool on every pass.
            if generation is not None and generation != self._generation:
                return
            # THE HEARTBEAT, at the top of the body so it measures the loop
            # rather than any one call inside it. A thread blocked anywhere
            # below stops beating; a thread that is merely idle does not,
            # because `_q.get` returns on the flush interval either way.
            self._heartbeat = _now()
            self._beats += 1
            beats_here += 1
            # PROGRESS OBSERVED — CLEAR THE BACKOFF. A second beat means this
            # thread completed a whole pass, so whatever wedged its predecessor
            # is demonstrably not blocking this one, and the multiplier that
            # exists to rate-limit replacements INTO a standing obstacle has
            # nothing left to be about.
            #
            # ⚠ IT HAS TO BE HERE RATHER THAN AT REPLACEMENT TIME, and that is
            # the whole defect: `_due_for_replacement` multiplies by this
            # value, so an inflated multiplier delays the branch that used to
            # lower it — the reset became unreachable for as long as it
            # mattered. It also covers the thread that dies CLEANLY: nothing on
            # that path touched the backoff, so its successor inherited a
            # stale outage's multiplier for no reason at all.
            #
            # Exactly once per thread (== rather than >=), and after the
            # generation check above, so a superseded thread retires before it
            # can clear a backoff a newer replacement just raised.
            if beats_here == 2:
                self._wedge_backoff = 1
            try:
                self._q.get(timeout=self.flush_interval)
            except queue.Empty:
                pass
            # Wrapped for the same reason the org policy tick below is: nothing
            # may stop event delivery. This call was bare, so ANY exception here
            # killed the dispatcher thread outright and every later event in the
            # process silently stopped being delivered — the spool kept them,
            # but nothing was left alive to retry. Found by the race fixed in
            # _flush_spool, which reached this line as a RuntimeError.
            try:
                # #337 · THIS thread's identity, not the current generation's.
                # Without it a superseded thread mid-pass claimed rows as its
                # replacement and extend_lease honoured it — the opposite of
                # what leased_by is for.
                self._flush_spool(holder=self._holder(generation))
                self._loop_error = None          # #424 · a pass that completed clears it
            except Exception as exc:             # noqa: BLE001 — type name only
                # #424 · THE LOOP'S OWN ERROR: this pass failed outside any one
                # spool, so it is filed under no spool's name.
                self._loop_error = shown_text(f"{type(exc).__name__}: {exc}")[:500]
                _debug("foxy-audit: spool flush failed (%s)", type(exc).__name__)
            # Org policy rides THIS thread rather than getting its own (P4 §B2).
            # It is TTL-gated, so ~12 requests an hour per process, and it is
            # wrapped because a policy problem must never stop event delivery.
            try:
                from . import org_policy
                org_policy.tick()
            except Exception as exc:         # noqa: BLE001 — type name only
                _debug("foxy-audit: org policy tick failed (%s)", type(exc).__name__)
            # #412 · COMPACTION RIDES THIS THREAD, NEVER THE CUSTOMER'S. Wrapped
            # like the two above: nothing may stop event delivery.
            try:
                self._compact()
            except Exception as exc:         # noqa: BLE001 — type name only
                _debug("foxy-audit: spool compaction failed (%s)", type(exc).__name__)

    def _compact(self) -> None:
        """Give every registered spool the compaction it owes, if one is due.

        #412 gate · a VACUUM on first open ran on whatever thread opened the
        spool — ``FoxyClient.__init__`` or the first ``submit`` — measured at
        2.90 s at the 100 000-row cap, straight out of the customer's startup
        or their ``audit_required`` budget. It runs here instead, on the
        delivery thread, and :meth:`EventSpool.compact_if_pending` decides
        whether one is owed and rate-limits it per file."""
        now = _now()
        if self._compact_not_before is None:
            self._compact_not_before = now + COMPACT_FIRST_DELAY_SECONDS
        if now < self._compact_not_before or now < self._next_compact_check:
            return
        self._next_compact_check = now + COMPACT_CHECK_SECONDS
        for path in tuple(self._paths):
            # 🔴 #412 gate item 3 · NEVER START ONE ONCE SHUTDOWN IS SIGNALLED.
            # A VACUUM holds the write lock for its whole run, and the at-exit
            # drain's first `due()` needs that lock — so a compaction begun
            # now would stand between the dying process and its last delivery.
            if self._shutdown:
                return
            # iris-b1b rework 2 · C4 · ONE PATH AT A TIME, the way `_flush_spool`
            # isolates delivery: a path that raises — unreadable, a directory,
            # permissions changed — used to end the loop, and every path after
            # it that owed a compaction was skipped on every check for as long
            # as the first kept failing. The failure is recorded, under its own
            # name (rework 3 · W5), and the loop goes on.
            try:
                resolved = path if path is not None else default_path()
                if os.path.exists(resolved):
                    spool = self._spool_for(path)
                    # iris-b1c item 2 · NOT WHILE THE MIGRATION STILL OWES WORK.
                    # Each open fingerprints and blanks a batch; a compaction
                    # now is spent on a file the next opens make dirty again,
                    # and its hourly stamp holds back the one that would clean
                    # it. Skipped without claiming, so it spends no rate limit.
                    if spool.migration_pending():
                        continue
                    # iris-b1b B5 · `abort` covers the window between the check
                    # above and the connection being published, where `flush()`
                    # has nothing to interrupt yet. See `compact_if_pending`.
                    spool.compact_if_pending(
                        on_connection=self._set_compacting,
                        abort=self._compaction_should_stop)
                self._compaction_errors.pop(path, None)
            except Exception as exc:             # noqa: BLE001 — type name only
                # 🔴 iris-b1b rework 3 · W5 · UNDER ITS OWN NAME. C4 wrote this
                # into `_last_error`, which `health()` and `foxy doctor` print
                # as the LAST DELIVERY ERROR: a compaction failure read as a
                # delivery failure, and overwrote a real one (at a610c7a a
                # ConnectionError gave way to "OperationalError: unable to open
                # database file"). `health()` reports it as a compaction problem.
                self._compaction_errors[path] = f"{type(exc).__name__}: {exc}"[:500]
                _debug("foxy-audit: spool at %s could not be compacted (%s)",
                       path, type(exc).__name__)

    def _set_compacting(self, conn) -> None:
        self._compacting = conn

    def _compaction_should_stop(self) -> bool:
        """Asked by a running compaction, from its own thread: has ``flush()``
        signalled shutdown? Read live — before the VACUUM is issued and every
        ``spool.ABORT_CHECK_EVERY`` VM instructions during it. A rebuild too
        small to reach that first check is never asked, and just finishes, in
        milliseconds (rework G9)."""
        return self._shutdown

    def _interrupt_compaction(self) -> None:
        """Abort an in-flight VACUUM. ``sqlite3.Connection.interrupt`` is the
        one call documented as safe from another thread; the attempt is owed
        again and due at once (``EventSpool.compact_if_pending``)."""
        conn = self._compacting
        if conn is None:
            return
        try:
            conn.interrupt()
        except Exception:                        # noqa: BLE001 — closed meanwhile
            pass

    @staticmethod
    def _post(endpoint: str, api_key: str, body: list):
        # #413 · no redirects, and no proxy for a loopback endpoint — the two
        # ways the bearer header could leave by a route the scheme rule never
        # judged. See `config.send_options`.
        return requests.post(
            endpoint, json=body,
            headers={"Authorization": f"Bearer {api_key}",
                     "Content-Type": "application/json"},
            timeout=POST_TIMEOUT_SECONDS,
            **send_options(endpoint),
        )

    def _flush_spool(self, paths: set[str | None] | None = None,
                     deadline: float | None = None,
                     ignore_lease: bool = False,
                     holder: str | None = None) -> int:
        """Deliver one batch per path. Returns how many rows were ATTEMPTED.

        The return value is what lets ``flush()`` know whether there is more to
        do; it says nothing about how many landed, and a caller must not read it
        as a delivery count.

        ``deadline`` (a ``_now()`` value) abandons the pass part-way. Only
        ``flush()`` passes one — the background loop has all the time in the
        world, and work it dropped would simply be redone a second later.

        ⚠ A PASS IS NOT A SMALL UNIT OF WORK, WHICH IS WHY THIS ARGUMENT HAD
        TO EXIST. One pass is a POST per ``(endpoint, api_key)`` group per path,
        each up to ``_post``'s ten-second timeout, plus up to ``len(body)``
        attribution-refusal retries and three ladder rungs. A budget checked
        only BETWEEN passes therefore bounds nothing: measured at 8.1 s against
        a 5 s budget with four spool paths and a one-second stand-in for the
        POST — roughly 81 s with the real timeout.

        Checked before each path, before each group, AND INSIDE THE TWO RETRY
        LOOPS A GROUP CAN ENTER, so the overrun is at most ONE in-flight
        request. That is the irreducible unit: a POST already on the wire
        cannot be called back.

        ⚠ THE LOOPS WERE THE HOLE, AND A PLAIN OUTAGE DOES NOT REACH THEM —
        which is why checking "before each group" measured as correct and was
        not. A connection error raises, routes straight to ``spool.retry``, and
        neither retry loop is entered at all; it takes a real 422 to get there.
        With one, a single group re-POSTs once per refused attribution and once
        per ladder rung. Measured against a 0.5 s budget with a one-second
        stand-in POST: the refusal loop ran 6 POSTs in 6.03 s and the ladder 4
        in 4.03 s, where the docstring claimed 1.5 s — about 40 s and 70 s of
        held interpreter shutdown at the real ten-second timeout.

        ⚠ AND A PATH THAT RAISES NO LONGER TAKES THE OTHERS DOWN WITH IT. This
        loop had no per-path guard, so one unreadable spool — a path that is a
        directory, a file whose permissions changed — raised out of the whole
        pass. With two paths that is delivery decided by set-hash ordering:
        measured, the bad path sorted first and three consecutive passes posted
        nothing while the healthy spool's rows stayed pending, for the life of
        the process. Each path is isolated and the failure is recorded; a path
        that raised contributes 0 to ``attempted``, so a pass in which EVERY
        path fails stops the at-exit drain rather than spinning on it.
        """
        attempted = 0
        # SNAPSHOT. `self._paths` is mutated by `resume()` on whatever thread
        # constructed a FoxyClient, while this loop runs on the dispatcher
        # thread. Iterating it live raised "Set changed size during iteration"
        # the moment a second client was created mid-flush.
        # #338 · REGISTERED PATHS ONLY; an empty set is a no-op. This fell
        # through `{None}` — the default spool — for a dispatcher that had
        # never been told a path: a process that imported the SDK and never
        # audited, a client that only ever used a custom `spool_path`, the test
        # fixtures' teardown. At exit `flush()` then created `~/.foxy-audit/`
        # and `spool.sqlite3` (WAL, chmod 0600, the ALTER loop) in a process
        # that never asked for a spool, with the real `requests.post` behind
        # it — which is how #336 reached a developer's real spool. `None`
        # reaches `_paths` solely through `submit` and `resume`, so every
        # default-configured client that ever audited is still flushed.
        for path in tuple(paths or self._paths):
            if deadline is not None and _now() >= deadline:
                break
            try:
                attempted += self._flush_path(path, deadline, ignore_lease,
                                              holder=holder)
            except Exception as exc:             # noqa: BLE001 — type name only
                # ISOLATED, NOT SWALLOWED. `health()` opens every path itself
                # and already names an unreadable one in `problems`; what was
                # missing was that the DELIVERY loop went on to the next path,
                # so this records the reason where `foxy doctor` prints it and
                # carries on rather than abandoning the pass. #424 · under THIS
                # path's name.
                self._delivery_errors[path] = shown_text(f"{type(exc).__name__}: {exc}")[:500]
                _debug("foxy-audit: spool at %s could not be flushed (%s)",
                       path, type(exc).__name__)
        return attempted

    def _flush_path(self, path: str | None, deadline: float | None = None,
                    ignore_lease: bool = False,
                    holder: str | None = None) -> int:
        """One batch for ONE spool path. Returns how many rows were ATTEMPTED.

        Split out of :meth:`_flush_spool` so that a path which raises is one
        path failing rather than the pass ending — see that method for what
        that cost. Everything below is per-path; the budget and the ordering
        are the caller's.
        """
        spool = self._spool_for(path)
        # #337 · (c) the lease names its holder. A pass with no stated holder
        # is the delivery thread of this process, of the current generation.
        holder = holder if holder is not None else self._holder(self._generation)
        rows = spool.due(self.batch_size, ignore_lease=ignore_lease, holder=holder)
        # #334.8 · "ATTEMPTED" MEANS A POST WAS MADE. This returned `len(rows)`
        # even when the deadline fired before the first request, so a dying
        # process reported rows it had merely leased as attempted and the
        # at-exit drain counted a pass in which nothing left the machine.
        attempted = 0
        if not rows:
            return 0
        grouped = defaultdict(list)
        for row in rows:
            grouped[(row["endpoint"], row["api_key"])].append(row)
        pending_groups = list(grouped.items())
        for index, ((endpoint, api_key), batch) in enumerate(pending_groups):
            if deadline is not None and _now() >= deadline:
                # #337 · THE GROUPS THIS PASS WILL NOT REACH GIVE THEIR LEASES
                # BACK. They were claimed up front with the rest of the batch;
                # left leased under this holder they would keep a waiter in
                # this process waiting on nothing for a whole lease period.
                for _key, unreached in pending_groups[index:]:
                    spool.release(unreached, holder)
                break
            try:
                # #413 · THE BACKSTOP AT THE WIRE. `FoxyConfig` refuses a
                # plain-http, non-loopback endpoint at build time, but a row's
                # endpoint comes from the ROW, and `EventSpool.enqueue` is a
                # public door that takes any string. Refused here too, unless a
                # config in this process deliberately allowed that endpoint;
                # the rows are kept and retried, with the refusal as their
                # `last_error`, which is what `foxy doctor` prints. 🔴 Rework 3
                # · W1 · judged on the host `requests` connects to, and a URL
                # the two parsers read differently is refused even if a config
                # here allowed it: the opt-out cannot vouch for a host nobody
                # can name.
                # #425 item 10 · `config.key_may_go`, the rule written once,
                # with the opt-out read per endpoint from this dispatcher's set.
                if not key_may_go(endpoint, normal_endpoint(endpoint) in self._insecure_ok):
                    raise InsecureEndpointError(_refusal(endpoint))
                body = [json.loads(row["payload"]) for row in batch]
                # WHICH RUNGS EACH ROW CARRIES, captured before anything
                # is stripped. Intersected at ack time with what the batch
                # actually lost, because both halves are per-something-else:
                # what a row HELD is per row, what was DROPPED is per batch.
                carried = [_rungs_in(event) for event in body]
                # Already known to be refused here: strip those rungs up
                # front rather than spend a doomed request per batch for the
                # rest of the retry window. ONLY those rungs — stripping a
                # rung this endpoint never refused is how a typed-tag
                # rejection came to cost unrelated rows their provenance.
                stripped = [name for name, keys, _why in _DEGRADE_LADDER
                            if name in _latched_rungs(endpoint)
                            and _strip_provenance(body, keys)]
                resp = self._post(endpoint, api_key, body)
                attempted += len(batch)
                # 🔴 SEMANTIC BEFORE CAPABILITY, AND WITHOUT LATCHING (#256).
                # A refusal that NAMES one of this batch's system_ids is
                # about THAT SYSTEM — retired, or never declared here — not
                # about the endpoint's ability to hold an attribution. So
                # only the rows carrying that id lose theirs, and nothing is
                # remembered: the next batch tries again in full, because
                # nothing has been learned about the endpoint.
                #
                # LOOPED, because the router raises on the FIRST bad id it
                # meets, so a batch naming two retired systems needs two
                # passes. Bounded twice over: each pass must drop at least
                # one row's attribution or it stops, and there are at most
                # as many distinct ids as rows.
                refused = set()
                for _ in range(len(body)):
                    # THE BUDGET, INSIDE THE LOOP. One POST per refused
                    # attribution, and a batch names as many systems as it
                    # has rows. Leaving here mid-loop is safe: `resp` is
                    # still the 422, so `raise_for_status` below sends the
                    # whole batch to `spool.retry` intact.
                    if deadline is not None and _now() >= deadline:
                        break
                    named = _refused_attributions(resp, body)
                    if not named:
                        break
                    dropped = _drop_attribution(body, named)
                    if not dropped:
                        break
                    refused.update(dropped)
                    log.warning(
                        "foxy-audit: %s refused the attribution %s; "
                        "resending %d event(s) without it. The system is "
                        "retired or is not declared in this workspace. "
                        "The events are intact, and every other event in "
                        "this batch keeps its attribution.",
                        shown_endpoint(endpoint), " / ".join(named), len(dropped))
                    spool.extend_lease(batch, holder)   # #337 · (b)
                    resp = self._post(endpoint, api_key, body)
                # ESCALATE ONE RUNG AT A TIME, newest key set first. A
                # blanket strip would answer "policy_tag_raw is unknown here"
                # by also dropping ruleset provenance the backend accepts,
                # and then latch that lie for 900 seconds. The ladder's
                # nesting (see _DEGRADE_LADDER) makes this terminate in at
                # most one extra POST beyond the true boundary.
                #
                # Each retry is bounded by _strip_provenance's return value:
                # a rung this batch does not carry is skipped rather than
                # re-POSTed byte-identically to the request that just failed.
                #
                # Ingest validates `payload: List[LogIngest]` as ONE unit, so
                # a 422 rejects every event in the request, not just the
                # guarded one. A provenance nicety must never cost a customer
                # their audit trail, and a self-hosted, lagging or frozen
                # deployment is not ours to sequence.
                # #259 · VALUE REFUSALS FIRST, INDEPENDENT OF LADDER POSITION.
                # A value refusal says this backend KNOWS the key and dislikes
                # what one event put in it. Its rung is stripped — that rung
                # only — so the batch lands, and NOT latched: the endpoint
                # accepts the key, and disabling it for 900 s would cost every
                # other event its provenance over a value nobody else sent.
                #
                # ⚠ RESOLVED HERE, BEFORE THE LADDER, AND NOT INSIDE IT. The
                # first cut answered a value refusal from within the rung loop
                # and skipped rungs whose keys it did not name — so one 422
                # carrying BOTH a bare capability refusal for `system_id` and a
                # value refusal for `policy_tag_raw` walked past rung 1, fixed
                # rung 2, and left the capability refusal standing: 2 POSTs, 0
                # receipts, re-queued forever. The old ladder over-stripped but
                # landed. Now every value refusal is answered first, and the
                # capability ladder runs on whatever 422 remains. Bounded by the
                # rung count, and each pass must strip something or it stops.
                for _ in range(len(_DEGRADE_LADDER)):
                    if deadline is not None and _now() >= deadline:
                        break
                    refused_key = _value_refused_key(resp)
                    if refused_key is None:
                        break
                    rung = next(((name, keys, why) for name, keys, why in _DEGRADE_LADDER
                                 if refused_key in keys), None)
                    if rung is None or not _strip_provenance(body, rung[1]):
                        break
                    name, keys, why = rung
                    log.warning("foxy-audit: %s refused the value of %s; "
                                "resending this batch without %s. The key "
                                "itself is accepted and stays on.",
                                shown_endpoint(endpoint), _keys_phrase(keys), why)
                    # RECORDED IN THE RECEIPT, NOT LATCHED. `stripped` is what
                    # the ack reads to stamp `foxy_degraded` on each row that
                    # held the rung; the first cut stripped the key and told the
                    # receipt nothing, so rows lost their attribution on-chain
                    # while the local evidence said nothing degraded. The latch
                    # (`escalated`) stays untouched — the endpoint accepts the
                    # key.
                    stripped.append(name)
                    spool.extend_lease(batch, holder)   # #337 · (b)
                    resp = self._post(endpoint, api_key, body)
                escalated = []
                for name, keys, why in _DEGRADE_LADDER:
                    # Same budget, same rung-shaped cost: three more POSTs.
                    # Leaving early also leaves `escalated` unlatched,
                    # because the latch below requires the strip to have
                    # actually fixed the response — so a rung is never
                    # recorded as refused on the strength of a timeout.
                    if deadline is not None and _now() >= deadline:
                        break
                    if not _rejects_unsupported_fields(resp):
                        break
                    if name in stripped or not _strip_provenance(body, keys):
                        continue
                    log.warning("foxy-audit: %s rejected %s; resending "
                                "without %s.", shown_endpoint(endpoint),
                                _keys_phrase(keys), why)
                    escalated.append(name)
                    spool.extend_lease(batch, holder)   # #337 · (b)
                    resp = self._post(endpoint, api_key, body)
                # Only NOW, and only if dropping those keys is what fixed it.
                # "unsupported fields" is the validator's message for ANY
                # unknown key, so a backend rejecting something else entirely
                # — one older than `policy_rules`, say — would otherwise
                # disable these keys for the whole retry window while the
                # actual offender went untouched and the batch kept failing.
                #
                # #259, FIXED (2026-09-20). "unsupported fields" is also the
                # prefix of the VALUE refusals — `policy_tag_raw is not a
                # spelling of policy_tag`, `system_id is not an AI system
                # id` — which say a key this backend KNOWS carries a bad
                # value. Read as a capability refusal, such a 422 walked the
                # ladder: rung 1 stripped, the 422 persisting, rung 2 fixing
                # it, and BOTH latching — `system_id` disabled for 900
                # seconds against a backend that accepts it. Before the
                # `system_id` rung the same 422 latched `policy_tag_raw`
                # alone; R3 widened it. `_value_refused_key` now reads the
                # key the suffix names, the loop BEFORE the ladder strips that
                # rung for THIS batch only, and nothing latches. Still unreachable
                # from this SDK (every value refusal is mirrored
                # client-side), still lands the batch when a hand-edited
                # spool reaches it — but no longer at the cost of every
                # other event's attribution. Pinned by
                # test_a_value_refusal_strips_its_own_rung_and_latches_nothing.
                # 🔴 #413 gate · A 3xx IS NOT A DELIVERY. Checked HERE, before
                # anything reads the response as success: the latch just
                # below and the `json()` fallback further down both did. With
                # redirects off (`send_options`), a 3xx reached the fallback
                # meant for a 202 with a non-JSON body, and `spool.ack` deleted
                # the batch and wrote an "accepted" receipt. Raising sends it to
                # the `except` below: `spool.retry`, rows kept, this reason as
                # `last_error`. Anything below 200 is no delivery either.
                if not 200 <= resp.status_code < 300 and resp.status_code < 400:
                    raise EndpointRedirected(redirect_refusal(
                        resp.status_code, resp.headers.get("Location")))
                if escalated and resp.status_code < 400:
                    marked_at = time.time()
                    for name in escalated:
                        _no_provenance[(endpoint, name)] = marked_at
                    stripped.extend(escalated)
                resp.raise_for_status()
                # #414 · ONLY THE BACKEND'S OWN ACKNOWLEDGEMENT DELIVERS. Until
                # iris-b13 a non-JSON 2xx became {"status": "accepted"} and so did
                # JSON that was not an object (9cbe743), and `spool.ack` deleted
                # the batch either way. A row is acked now only when a receipt
                # names its event_id (`acknowledged_ids`); a reply that names none
                # raises into the except below (`spool.retry`, rows kept, the
                # reason as `last_error`), and rows a real acknowledgement leaves
                # out are retried on their own. Retrying is safe: the backend
                # answers a resent event_id with the original receipt.
                try:
                    response = resp.json()
                except ValueError:
                    response = None
                acked = acknowledged_ids(response)
                named = [acked is not None and str(row["event_id"]) in acked for row in batch]
                if not any(named):
                    raise NotAcknowledged(not_acknowledged(
                        resp.status_code, resp.headers.get("Content-Type"), 0, len(batch)))
                partial = None
                if not all(named):
                    partial = "NotAcknowledged: " + not_acknowledged(
                        resp.status_code, resp.headers.get("Content-Type"), sum(named), len(batch))
                    spool.retry([row for row, n in zip(batch, named) if not n], partial)
                if stripped or refused:
                    # RECORDED, not merely logged — and recorded LOCALLY, in
                    # the spool receipt, because it cannot ride on the wire:
                    # a marker key would itself be unknown to the very
                    # backend that just rejected an unknown key, so telling
                    # the ledger about the degradation would re-trigger the
                    # failure it describes.
                    by_marker = defaultdict(list)
                    for index, (row, held) in enumerate(zip(batch, carried)):
                        if not named[index]:
                            continue        # #414 · retried above, not acked
                        # What this row actually LOST: what it held, kept to
                        # what the batch dropped. A row carrying provenance
                        # in a batch where only the typed tag was stripped
                        # lost nothing and must not say it did.
                        #
                        # The semantic refusal is per ROW rather than per
                        # batch, so it joins from the index side. It can
                        # coexist with the rung: a row whose attribution was
                        # refused by name, in a batch that then met a
                        # backend refusing the key outright, honestly lost
                        # it both ways.
                        markers = tuple(n for n in held if n in stripped)
                        if index in refused:
                            markers += (_DEGRADED_ATTRIBUTION,)
                        by_marker[markers].append(row)
                    for markers, rows_for in by_marker.items():
                        spool.ack(rows_for,
                                  dict(response, foxy_degraded=list(markers))
                                  if markers else response)
                else:
                    spool.ack([row for row, n in zip(batch, named) if n], response)
                # #334.2 · A SUCCESSFUL ACK CLEARS THE IN-PROCESS ERROR. It was
                # set on every failure and never unset, and `health()` reads
                # it AHEAD of the spool's own last_error (which `ack` clears),
                # so a process that had one outage a week ago reported it as
                # the last delivery error for the rest of its life. #424 · THIS
                # PATH'S only: an ack on one spool says nothing about another.
                if partial:
                    self._delivery_errors[path] = partial    # #414 · rows are still waiting
                else:
                    self._delivery_errors.pop(path, None)
            except Exception as exc:
                # iris-b1c item 11 · THE ENDPOINT WITHOUT ITS USERINFO, everywhere
                # this goes: an exception can quote the URL (`requests`'
                # InvalidURL does), and each of these is printed or logged.
                error = shown_text(f"{type(exc).__name__}: {exc}", endpoint)
                spool.retry(batch, error)
                self._delivery_errors[path] = error[:500]
                _debug("foxy-audit POST failed; event(s) retained: %s", error)
        return attempted

    def flush(self) -> None:
        """Drain at exit — repeatedly, and bounded.

        ⚠ THIS USED TO BE ONE CALL, AND ``_flush_spool`` TAKES AT MOST
        ``batch_size`` (10) ROWS PER PATH. So a process holding 200 undelivered
        events shipped ten of them at exit and left 190 to "the next run" — at
        precisely the moment there may not be one. A container that is scaling
        down, a CI job, a batch script: the next run is the failure case, not
        the normal one.

        BOUNDED THREE WAYS, because this is the ``atexit`` handler and a library
        that hangs a customer's interpreter shutdown is worse than one that
        leaves rows behind: a wall-clock budget, a stop as soon as a pass
        attempts nothing, and a stop on the first exception. A batch that fails
        is rescheduled into the future by ``spool.retry`` and so is not returned
        by the next ``due()``, which is what makes the loop terminate on a dead
        backend rather than spin against it.

        ⚠ AND THE LEASE IS DROPPED, WHICH IS THE ONE PLACE THAT IS CORRECT.
        ``due()`` reserves the rows it hands out, and the join above is two
        seconds against a POST that runs to ten — so at exit the worker is
        normally still holding a lease on every due row, this drain found
        nothing to attempt, and returned. Measured: five rows, a healthy
        backend, ``flush()`` POSTed 0 and left all five pending. The row is
        going nowhere otherwise, because the thread holding it is about to die
        with the process, and a re-send is deduplicated by the backend on
        ``event_id`` — which is exactly what this did before the lease existed.
        ``ignore_lease`` drops the reservation and NOT the retry backoff; see
        :meth:`EventSpool.due` for why those had to stop being one column.

        ⚠ THE BUDGET IS PASSED INTO THE PASS, NOT MERELY CHECKED AROUND IT,
        AND THE FIRST VERSION OF THIS DOCSTRING WAS A LIE BECAUSE IT WAS NOT.
        Checked only between passes, "a wall-clock budget" bounded nothing: one
        pass is a POST per group per path at ten seconds each, so four spool
        paths and a black-holing backend held interpreter shutdown for 8.1 s
        against a 5 s budget with a one-second stand-in POST — about 81 s in
        reality, and worse than 1.14.0 because this loop guarantees at least two
        passes where that did one.

        So the honest bound is: ``exit_drain_seconds`` PLUS AT MOST ONE IN-FLIGHT
        REQUEST. A POST already on the wire cannot be recalled, and that residue
        is stated rather than rounded away.

        ⚠ #412 gate item 3 · A COMPACTION IS NOT AN IN-FLIGHT REQUEST, and for
        one release it silently broke the sentence above: a VACUUM on the
        delivery thread holds the write lock, and this drain's first ``due()``
        waited behind it for up to the 30-second busy timeout. So shutdown is
        signalled first (no new compaction starts), an in-flight one is
        interrupted — it rolls back and is owed again, nothing is lost — and
        only then does the join begin. The bound above holds as written.

        ⚠ iris-b1b B5 · "no new compaction starts" had a hole: a compaction that
        had passed its shutdown check but not yet published its connection had
        nothing here to interrupt, and ran after all. It now asks
        ``_compaction_should_stop`` itself — before the VACUUM is issued and
        every ``spool.ABORT_CHECK_EVERY`` VM instructions during it — so the
        flag set on the first line below stops it within that many
        instructions. Rework G9: a rebuild too small to reach that first check
        is not stopped; it just finishes, in milliseconds, and that residue is
        the only wait a compaction can add to the bound above.
        """
        self._shutdown = True
        self._interrupt_compaction()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        deadline = _now() + self.exit_drain_seconds
        while True:
            # Wrapped for the same reason the loop's call is. This one is the
            # atexit handler, so an exception here surfaces during interpreter
            # shutdown, in the customer's process, out of a library they did not
            # call — and it cannot help them: the spool is durable, so the
            # events survive to the next run either way.
            try:
                attempted = self._flush_spool(deadline=deadline,
                                              ignore_lease=True)
            except Exception as exc:             # noqa: BLE001 — type name only
                _debug("foxy-audit: final spool flush failed (%s)",
                       type(exc).__name__)
                return
            if not attempted or _now() >= deadline:
                return

    def health(self, paths: set[str | None] | None = None,
               configured: tuple = ()) -> dict:
        """Is delivery working? A LOCAL, in-process answer.

        The third of #327's defects was that there was no way to ask. Every
        failure logged at ``log.debug``; a caller could learn something was
        wrong only through ``audit_required=True`` and a ``TimeoutError``, which
        says "no receipt for this event" and never "the dispatcher is dead and
        nothing has been delivered for a week".

        🔴 THIS NEVER GOES ON THE WIRE, AND THAT IS A CONSTRAINT RATHER THAN AN
        OVERSIGHT. ``event_metadata`` is chain material and the backend
        validates it against a strict allowlist: an unknown key there 422s the
        WHOLE batch, and ``_DEGRADE_LADDER`` answers a 422 by stripping and
        latching provenance for 900 seconds. A health field on the wire would
        turn an observability fix into an evidence OUTAGE — a worse defect than
        the one it reports. It is returned to the caller and printed by ``foxy
        doctor``; it is never serialised into a payload.
          Guarded by ``test_delivery_health_never_becomes_a_key_on_the_wire``.

        ``problems`` is the deliverable rather than the individual numbers: a
        list of sentences naming what is wrong, empty when nothing is. ``foxy
        doctor`` prints it verbatim, so the wording is operator-facing.

        #425 item 1 · ``notices`` are sentences in the same voice about states
        that need nobody to act: rows kept for a key or endpoint this process is
        not configured with (another application sharing the spool, a rotated
        key), and a compaction the delivery thread has not run yet. They never
        make ``healthy`` false, so ``foxy doctor`` prints them and still exits 0.
        A compaction whose last attempt FAILED stays in ``problems``: the old
        keys stay in freed space until someone acts.
        """
        problems: list[str] = []
        notices: list[str] = []
        alive = bool(self._thread is not None and self._thread.is_alive())
        wedged = alive and self._is_wedged()
        beat_age = (_now() - self._heartbeat) if self._heartbeat else None

        pending = 0
        unknown_age = 0
        awaiting_key = 0
        unmigrated = 0
        unfingerprintable = 0
        oldest: float | None = None
        recorded_error: str | None = None
        spools = []
        # #338 · the same fallback, removed for the same reason: `health()` on
        # a dispatcher that knows no path must not CREATE the default spool to
        # report on it. `foxy doctor` names its spool explicitly (`health({path})`
        # via the module-level `health(cfg)`), so a fresh process still reads
        # the file the customer's application uses.
        for path in tuple(paths if paths is not None else self._paths):
            # #334.12 · A READOUT HAS NO WRITE SIDE EFFECTS. `EventSpool()`
            # creates the file, chmods it and runs the schema loop, so `foxy
            # doctor` on a machine whose application had never audited created
            # a spool the application would never use — and `sudo foxy doctor`
            # left a root-owned one behind. A path with no file yet is reported
            # as exactly that, and nothing is opened.
            resolved = path if path is not None else default_path()
            if not os.path.exists(resolved):
                spools.append({"path": resolved, "absent": True, "pending": 0})
                continue
            try:
                stats = self._spool_for(path).stats(configured=configured)
            except Exception as exc:             # noqa: BLE001 — type name only
                # ⚠ `path` IS None FOR EVERY DEFAULT-CONFIGURED CLIENT, which
                # is most of them, so this branch used to say "the spool at
                # None could not be read" — naming the sentinel instead of the
                # file, on the one line an operator would act on. The success
                # branch had it right because `stats` reports the RESOLVED path;
                # this one had no stats to ask, so it has to resolve it itself.
                shown = path if path is not None else default_path()
                spools.append({"path": shown, "error": type(exc).__name__})
                problems.append(
                    f"the spool at {shown} could not be read ({type(exc).__name__})")
                continue
            spools.append(stats)
            pending += stats["pending"]
            unknown_age += stats["unknown_age"]
            awaiting_key += stats["awaiting_key"]
            unmigrated += stats["unmigrated"]
            unfingerprintable += stats["unfingerprintable"]
            if stats["compaction_pending"]:
                # #412 gate · SAID, NOT SILENT. Blanked keys can survive in
                # freed pages until the file is compacted; a kill mid-way or a
                # failed VACUUM used to leave that permanent and unreported.
                # #425 item 1 · SAID, AND RED ONLY WHEN SOMEONE HAS TO ACT. The
                # delivery thread pays a debt within the hour on its own, and the
                # first 1.18.0 open of any older file records one, so as a
                # problem it failed `foxy doctor` on every freshly migrated spool.
                # A compaction whose last attempt failed is not paid by waiting.
                failed = stats["compaction_error"]
                why = (f"the last attempt failed: {failed}" if failed else
                       "the delivery thread compacts it within the hour")
                (problems if failed else notices).append(
                    f"the spool at {stats['path']} may still hold old API keys "
                    f"in freed space until it is compacted ({why}); "
                    f"`foxy spool compact` does it now")
            if stats["oldest_pending_age"] is not None:
                oldest = max(oldest or 0.0, stats["oldest_pending_age"])
            if recorded_error is None:
                recorded_error = stats["last_error"]
            if stats["full"]:
                # ⚠ THE LIFETIME REFUSAL COUNT IS DELIBERATELY NOT FOLDED IN
                # HERE, and it was. It is already `refused_writes` in the
                # returned dict, which `foxy doctor` prints — so a copy inside
                # this sentence is a second place to keep in step, for a number
                # already reported, whose only possible guard is an assertion
                # about the sentence's wording. That is a guard checking a
                # token rather than a behaviour, and the first attempt at one
                # passed spuriously because the tmp path it was matching against
                # happened to contain the digit it was looking for.
                where = (f"at its ceiling of {stats['file_max_rows']} rows in "
                         f"total, counting rows under keys this process does not "
                         f"hold (`foxy spool status` lists them)"
                         if stats["file_full"] else
                         f"at its cap of {stats['max_rows']} rows for a key this "
                         f"process holds")
                problems.append(
                    f"the spool at {stats['path']} is FULL, {where}; new events "
                    f"are being refused, and nothing already spooled has been "
                    f"discarded")

        # iris-b1b rework 3 · W5 · a compaction that could not even be tried is
        # a compaction problem, named as one — never the "last delivery error".
        compaction_errors: dict[str, str] = {}
        for path in tuple(paths if paths is not None else self._paths):
            error = self._compaction_errors.get(path)
            if error:
                shown = path if path is not None else default_path()
                compaction_errors[shown] = error
                problems.append(
                    f"the spool at {shown} could not be compacted ({error}), so "
                    f"keys blanked from delivered rows may survive in its freed "
                    f"space; `foxy spool compact` tries it now")

        # #424 · THE REQUESTED PATHS' OWN delivery errors: the first one found, in
        # the order asked. Another spool's failure is not this readout's.
        delivery_error = next(
            (e for e in (self._delivery_errors.get(p)
                         for p in tuple(paths if paths is not None else self._paths)) if e),
            None)

        if wedged:
            # The WHEN is rate-limited even though the FACT is not, so the
            # sentence has to be able to say "not yet" rather than promise a
            # replacement the backoff is currently withholding.
            when = ("a replacement starts on the next event"
                    if self._due_for_replacement() else
                    "replacements are backing off, because the last one also "
                    "stalled before its first pass")
            problems.append(
                f"the delivery thread has made no progress for {beat_age:.0f}s; "
                f"{when}")
        if self._loop_error:
            # #424 · THE LOOP'S OWN ERROR, NAMED AS THAT. A pass that failed
            # outside any one spool delivered none of them, so it is said for
            # every readout — and it is never printed as a spool's `last_error`.
            problems.append(
                f"the delivery loop's last pass failed outside any one spool "
                f"({self._loop_error}); it tries again on its next pass")
        # ⚠ "NO THREAD" IS TWO DIFFERENT STATES AND ONLY ONE OF THEM IS A FAULT.
        # This asked `not alive` alone, which is TRUE in every process that has
        # simply not submitted anything yet — and `foxy doctor` is always such a
        # process. So any non-empty spool printed red, and a non-empty spool is
        # the ordinary state between two flushes: only a completely empty one
        # ever showed green. The readout was crying wolf on its own normal case.
        #
        # `_starts` is the discriminator, because it counts workers THIS process
        # began. Zero means nothing has needed one yet — a fact about the
        # process, not about delivery, and the next audited call starts one.
        # Above zero with no live thread means one ran and is gone, which is the
        # state #157 was about and the only one worth a red line.
        #
        # `_shutdown` excludes the deliberate case: after `flush()` the worker
        # has exited on purpose, and health asked during interpreter shutdown
        # must not describe that as a failure.
        if pending and not alive and self._starts and not self._shutdown:
            problems.append(
                f"{pending} event(s) are undelivered and the delivery thread "
                f"that was running has stopped; the next audited call starts a "
                f"replacement")
        if unknown_age:
            # ⚠ SILENTLY EXCLUDED BEFORE THIS, WHICH CLEARED THE ONE POPULATION
            # MOST LIKELY TO BE IN TROUBLE. `MIN(NULLIF(enqueued_at, 0))` drops
            # every row written before 1.15.0 added the column, so a spool that
            # was ENTIRELY such rows reported `oldest_pending_age: None`, the
            # staleness check below never ran, and health returned `healthy:
            # True, problems: []` while holding undelivered evidence of
            # completely unknown age. That is a customer upgrading with a
            # backlog — precisely who needs telling.
            #
            # Unknown is not "fine". The whole reason `stats` reports None
            # rather than 0 is that calling an unknown age fresh would say the
            # backlog is new when it may be a month deep; staying silent about
            # it says the same thing more quietly. Self-clearing: these rows
            # carry no timestamp only until they deliver.
            problems.append(
                f"{unknown_age} event(s) were spooled by a version older than "
                f"1.15.0, so how long they have been waiting cannot be "
                f"determined. It may be indefinitely. This clears as they "
                f"deliver")
        if awaiting_key:
            # #412 · NOT A FAULT IN DELIVERY, AND NOT SILENT EITHER. These rows
            # were enqueued under an `(endpoint, api_key)` pair this process is
            # not configured with — a rotated key, a re-pointed endpoint, or
            # another application sharing this spool. The key is no longer
            # stored with them, so they wait for a process that holds it rather
            # than go out under a key or to an endpoint they were not meant for.
            # iris-b1c item 16 · THE COUNT IS OVER FINGERPRINTED ROWS, and while
            # any row is not fingerprinted yet it is a floor, not the number:
            # a foreign legacy backlog is counted a batch per open.
            lead = f"at least {awaiting_key}" if unmigrated else f"{awaiting_key}"
            unknown = (f", and {unmigrated} more are not fingerprinted yet, so "
                       f"whose key they need is not known yet" if unmigrated else "")
            # #425 item 1 · A NOTICE. Nothing here is wrong with delivery: on a
            # spool two applications share, each one's readout sees the other's
            # rows this way, for good, and a healthcheck that is red forever on a
            # normal configuration is one nobody reads.
            notices.append(
                f"{lead} event(s) were spooled under an API key or "
                f"endpoint this process is not configured with{unknown}. They are "
                f"kept, not sent: they deliver when a process configured with that "
                f"key and endpoint runs. `foxy spool status` lists them; "
                f"`foxy spool drain` or `foxy spool rekey` moves them")
        if unfingerprintable:
            # iris-b1c item 14 · counted, reported, never dropped.
            problems.append(
                f"{unfingerprintable} event(s) carry neither an API key nor a key "
                f"fingerprint, so no process can ever deliver them: a row is sent "
                f"only under the key it was spooled with, and these name none. They "
                f"are kept, not dropped; `foxy spool status` lists them")
        if oldest is not None and oldest > STALE_BACKLOG_SECONDS:
            problems.append(
                f"the oldest undelivered event has been waiting {oldest / 3600:.1f}h "
                f": delivery is not draining")
        # ⚠ NO STANDALONE REFUSAL PROBLEM. `_refused_writes` is a LIFETIME
        # counter, set to 0 in __init__ and never reset, so raising it here made
        # one refusal pin `healthy: False` for the rest of the process — long
        # after the spool had drained and delivery was working perfectly. That
        # contradicts this module's own promise to be quiet when nothing is
        # wrong, and a permanently red readout is one nobody reads.
        #
        # `health()` answers "is delivery working NOW", so the live condition is
        # the full spool, reported above with the count folded in. The lifetime
        # total stays in `refused_writes` for anyone who asks, `foxy doctor`
        # prints it whenever it is non-zero even on a green run, and each
        # refusal was logged at WARNING when it happened. Nothing is hidden;
        # what changed is that history no longer masquerades as current state.

        return {
            "healthy": not problems,
            "problems": problems,
            # #425 item 1 · states that need nobody to act; never in `healthy`.
            "notices": notices,
            "thread_alive": alive,
            "wedged": wedged,
            "heartbeat_age": beat_age,
            "beats": self._beats,
            "starts": self._starts,
            "wedged_restarts": self._wedged_restarts,
            "pending": pending,
            "oldest_pending_age": oldest,
            # How many pending rows carry no enqueue time — written before
            # 1.15.0 added the column. `oldest_pending_age` is computed over the
            # rest, so without this the two together would read as "nothing is
            # old" when the truth is "nothing is datable".
            "unknown_age": unknown_age,
            # #412 · pending rows this process cannot send, because it does not
            # hold the key they were enqueued under. See `spool.key_ref`.
            "awaiting_key": awaiting_key,
            # Written by a pre-1.18.0 process, not fingerprinted yet; migrated
            # a batch per open, so this drains by itself.
            "unmigrated": unmigrated,
            # iris-b1c item 14 · rows no process can ever deliver.
            "unfingerprintable": unfingerprintable,
            "refused_writes": self._refused_writes,
            # ⚠ THE SPOOL'S RECORDED ERROR IS THE FALLBACK, AND IN THE ONE PLACE
            # THIS IS PRINTED IT IS THE ONLY SOURCE. `self._delivery_errors` is
            # in-process state set by delivery, and `foxy doctor` is a FRESH
            # process that has never delivered anything — so read from the
            # dispatcher alone this field is structurally always None exactly
            # where an operator is asking "why is my evidence not arriving?".
            # `spool.retry` persisted the reason on the row; that survives the
            # restart, which is the whole scenario. #424 · the in-process half is
            # the REQUESTED paths' own (above), never another spool's.
            "last_error": delivery_error or recorded_error,
            # rework 3 · W5 · path → why its compaction could not be tried.
            "compaction_errors": compaction_errors,
            "spools": spools,
        }


#: ``(endpoint, rung)`` pairs observed to be rejected, mapped to WHEN. Not
#: persisted, and not permanent either.
#:
#: ⚠ THE RUNG IN THAT KEY IS LOAD-BEARING AND WAS ADDED AT S13. This was
#: keyed by ENDPOINT ALONE while the strip removed ONE key set, and stayed that
#: way for a moment when the strip grew to two — so a backend that refuses only
#: ``policy_tag_raw``, which is exactly the FROZEN PRODUCTION one, latched on the
#: first miscased-tag row and every later batch went out with
#: ``ruleset_version``/``ruleset_hash`` pre-stripped from a backend that accepts
#: them. Silently, for 900 seconds, re-armed by the next miscased tag.
#:
#: That is worse than losing provenance. ``introspect.explain`` reads a row with
#: rule ids and no version as ``ruleset_unrecorded`` cause 1 — "the backend
#: rejected the provenance keys" — which would have been FALSE for those rows.
#: S14 and S17 spent four rounds making that sentence honest; a single-dimension
#: latch makes it lie again through a side door.
#:
#: The reasoning for not persisting was "a backend gets upgraded, and a cache
#: that outlived the process would keep stripping provenance long after the
#: reason went away" — which a never-expiring in-process latch contradicts for
#: exactly the deployments that matter. A dispatcher thread lives as long as its
#: process, so a long-running worker that met an old backend once during a
#: rollout would strip provenance for its entire lifetime, silently, with the
#: backend upgraded minutes later. Re-probing costs one 422 per endpoint per
#: window; never re-probing costs every guarded row its provenance.
_no_provenance: dict[str, float] = {}

#: How long a rejection is trusted before that rung is probed again.
PROVENANCE_RETRY_AFTER = 900.0

_DEGRADED_PROVENANCE = "ruleset_provenance_stripped"
_DEGRADED_TYPED_TAG = "policy_tag_raw_stripped"
#: This ENDPOINT cannot hold an attribution at all — a backend older than R2,
#: which does not know the key. Endpoint-wide, and latched.
_DEGRADED_SYSTEM_ID = "system_id_stripped"
#: THIS EVENT'S attribution was refused BY NAME — the system is retired, or was
#: never declared in this workspace. A different thing from the rung above, with
#: a different remedy, so it gets its own marker rather than borrowing one whose
#: meaning ("upgrade your backend") would be false. See
#: :func:`_refused_attributions`.
_DEGRADED_ATTRIBUTION = "system_id_refused"
#: #477 (1.20.0) · this ENDPOINT does not know the commitment key id: a backend
#: older than L40, production's 592ff8ca among them. Endpoint-wide, and latched.
_DEGRADED_KEY_ID = "commitment_key_id_stripped"
#: L56 (1.21.0) · this ENDPOINT does not know the egress marks: a backend older than L56. Endpoint-wide, and latched.
_DEGRADED_EGRESS = "egress_marks_stripped"

#: The other client-supplied ``event_metadata`` key a lagging backend can reject,
#: and therefore the other one this module has to be able to strip.
#:
#: ⚠ A SECOND TUPLE RATHER THAN A WIDER ``ruleset.PROVENANCE_KEYS``, decided
#: rather than defaulted. ``policy_tag_raw`` is the spelling the CALLER TYPED; it
#: describes neither the rules nor the interaction, so putting it in a tuple
#: named for ruleset provenance would make that name false everywhere it is read
#: — and ``test_explain_verifies_the_ruleset`` asserts, correctly, that
#: ``set(ruleset.provenance()) == set(ruleset.PROVENANCE_KEYS)``, which a third
#: member would break for a reason that has nothing to do with what it guards.
#: S14 set the precedent with ``client._ENFORCEMENT_KEYS`` beside
#: ``PROVENANCE_KEYS`` rather than inside it. Here rather than in ``ruleset``
#: because stripping is THIS module's job and ``client`` already imports it,
#: while ``dispatch`` importing ``client`` would be a cycle.
#:
#: ⚠ WITHOUT THIS, S13 IS AN EVIDENCE OUTAGE, NOT A FIX. Production is frozen
#: and will never allowlist the key: it answers "unsupported fields", the
#: degrade path fires, and a strip that removes nothing makes the resend
#: BYTE-IDENTICAL to the request that just failed — which
#: :func:`_strip_provenance` correctly refuses to send. No retry, then
#: ``raise_for_status``, then ``spool.retry`` re-queues the whole batch, forever.
TYPED_TAG_KEYS = ("policy_tag_raw",)

#: The THIRD client-supplied ``event_metadata`` key a lagging backend can refuse
#: — the AI-system attribution (R3). A third tuple for the reason there is a
#: second one: it describes neither the ruleset nor the caller's typed spelling,
#: it names a row in the customer's own declared inventory, and folding it into
#: either existing name would make that name false where it is read.
#:
#: ``client._reserve_provenance`` strips a CALLER's copy for a fourth reason
#: again — the SDK validates this value at configure time and this module
#: degrades it on refusal, and a hand-set copy would slip past both.
SYSTEM_ID_KEYS = ("system_id",)

#: The FOURTH (#477, 1.20.0): which key made the commitments. A tuple of its own
#: for the reason the others are: it describes the KEY, not the ruleset, the
#: spelling or the system. It is the newest key, so its rung is the first.
KEY_ID_KEYS = ("commitment_key_id",)

#: L56 (1.21.0) · THE FIFTH: the SDK's egress marks (`egress_checked`, `egress_stopped`, `guard_mode`). A tuple of
#: its own for the reason the others are: they describe the SDK's check of the record, not the key, the system, the
#: spelling or the ruleset. The newest keys, so the first rung; one rung for all three, because the ledger learnt
#: them in one change (L56), so a backend that knows one knows all three.
EGRESS_KEYS = ("egress_checked", "egress_stopped", "guard_mode")

#: The client-supplied key sets a backend can refuse, as RUNGS: a name, the keys,
#: and the remedy to tell an operator. NEWEST FIRST, which is also
#: OLDEST-BACKEND-LAST, and that ordering is the whole reason escalating one rung
#: at a time terminates cheaply.
#:
#: ⚠ THE INGEST ALLOWLIST HAS ONLY EVER GROWN, so the sets a backend refuses
#: are NESTED: {} ⊂ {system_id} ⊂ {system_id, policy_tag_raw} ⊂ {system_id,
#: policy_tag_raw, ruleset_*}. A backend that knows ``system_id`` (R2)
#: necessarily knows ``policy_tag_raw`` (S12), which necessarily knows the
#: provenance keys (1.7.0-era), because each was allowlisted before the one
#: after it. So stripping the newest rung and re-probing finds the true boundary
#: in at most one extra POST, and a backend refusing nothing still pays exactly
#: one. #477 (1.20.0) · ``commitment_key_id`` is newer than all of them, so it
#: is the innermost set and the first rung, for the reason below.
#:
#: ⚠ WHICH IS WHY ``system_id`` WENT IN FIRST RATHER THAN LAST. It is the
#: NEWEST key, so it is the one the most backends refuse. Appended instead, a
#: backend that refuses only ``system_id`` — every deployment older than R2,
#: including the frozen production one — would have had the typed tag stripped
#: first: a POST spent on a rung that backend was happy to take, a 422 that says
#: nothing new, and then a latch recording a refusal that never happened.
#:
#: If that nesting were ever violated — a backend refusing the ruleset keys but
#: not the typed tag — this over-strips the newer rungs for one retry window
#: rather than failing: rung 1 is applied, the 422 persists, rung 2 is applied,
#: and so on until the POST succeeds, and every rung applied latches. Degraded
#: and recorded, not broken. Stated because it is the assumption the cheapness
#: rests on, not a proof.
_DEGRADE_LADDER = (
    (_DEGRADED_EGRESS, EGRESS_KEYS,
     "the egress marks. The events are intact and every other field is "
     "unchanged, but they no longer say the SDK checked them for your AI's "
     "text, how many records it stopped, or the mode a call ran under; a "
     "backend that allowlists event_metadata['egress_checked'] restores them"),
    (_DEGRADED_KEY_ID, KEY_ID_KEYS,
     "the commitment key id. The events are intact and every other field is "
     "unchanged, but they no longer say which key made their commitments, so "
     "`foxy explain` tries each key; a backend that allowlists "
     "event_metadata['commitment_key_id'] restores it"),
    (_DEGRADED_SYSTEM_ID, SYSTEM_ID_KEYS,
     "the AI-system attribution. The events are intact and every other field is "
     "unchanged, but they no longer say which of your declared systems produced "
     "them; a backend that allowlists event_metadata['system_id'] restores it"),
    (_DEGRADED_TYPED_TAG, TYPED_TAG_KEYS,
     "the caller's typed policy-tag spelling. The canonical policy_tag is "
     "unaffected and the events are intact; a backend that allowlists "
     "event_metadata['policy_tag_raw'] restores the spelling"),
    (_DEGRADED_PROVENANCE, tuple(ruleset.PROVENANCE_KEYS),
     "ruleset provenance. The events are intact and keep their rule ids, but "
     "those ids no longer name the ruleset that explains them; upgrade the "
     "backend to restore it"),
)

#: Every key this module is able to remove — the default for
#: :func:`_strip_provenance`, i.e. "everything we could possibly drop".
_ALL_DEGRADE_KEYS = tuple(k for _name, keys, _why in _DEGRADE_LADDER for k in keys)


def _latched_rungs(endpoint: str) -> tuple:
    """Which rungs this endpoint is still known to refuse, in ladder order.

    Expiry is per rung, so an endpoint that refuses the typed tag can stop
    refusing it without dragging a provenance latch along, and vice versa.
    """
    live = []
    for name, _keys, _why in _DEGRADE_LADDER:
        marked = _no_provenance.get((endpoint, name))
        if marked is None:
            continue
        if time.time() - marked >= PROVENANCE_RETRY_AFTER:
            _no_provenance.pop((endpoint, name), None)
            continue
        live.append(name)
    return tuple(live)


def _rejects_unsupported_fields(resp) -> bool:
    """Is this the specific 422 that means "I do not know those keys"?

    Narrow on purpose. A blanket "422 -> drop fields and retry" would also fire
    on a genuinely malformed payload, where retrying with fewer fields is not a
    fix but a second way to be wrong. It matches the validator's own message
    (schemas.py: "event_metadata contains unsupported fields"), so a 422 about a
    bad hash or an oversized label still fails loudly and retries normally.
    """
    if getattr(resp, "status_code", None) != 422:
        return False
    try:
        return "unsupported fields" in resp.text
    except Exception:                        # noqa: BLE001 — a body we cannot read
        return False


#: ``unsupported fields: <key> …`` — the VALUE refusals' shape. The backend
#: raises them from the same validator family as the capability refusal, with
#: the capability phrase as their prefix and the offending KEY as the first
#: word after the colon (schemas.py: ``policy_tag_raw is not a tag spelling``,
#: ``policy_tag_raw is not a spelling of policy_tag``, ``system_id is not an AI
#: system id``). A capability refusal is the bare phrase, no colon.
_VALUE_REFUSAL_RE = re.compile(r"unsupported fields:\s*([A-Za-z_][A-Za-z0-9_]*)")


def _value_refused_key(resp) -> str | None:
    """The rung KEY whose VALUE this 422 refuses, or ``None``.

    #259 · a value refusal wears the capability phrase as its prefix, so
    :func:`_rejects_unsupported_fields` alone read "policy_tag_raw is not a
    spelling of policy_tag" as "I do not know those keys" and walked the whole
    ladder: ``system_id`` stripped first, the 422 persisting, ``policy_tag_raw``
    stripped, the POST landing — and BOTH latched, ``system_id`` disabled
    endpoint-wide for 900 seconds against a backend that accepts it.

    The suffix names the key. Only a key that has a rung on the ladder counts;
    anything else after the colon is a refusal this module has no move for and
    is left to ``raise_for_status``. Robust to the wording either side of the
    colon: the phrase is what marks the family, the first word after the colon
    is what names the key. The R2 ownership refusals also carry the colon
    (``system_id <uuid> names no AI system``) and are answered before the
    ladder runs, by :func:`_refused_attributions`.
    """
    if getattr(resp, "status_code", None) != 422:
        return None
    try:
        found = _VALUE_REFUSAL_RE.search(resp.text)
    except Exception:                        # noqa: BLE001 — a body we cannot read
        return None
    if found is None:
        return None
    key = found.group(1)
    return key if any(key in keys for _, keys, _ in _DEGRADE_LADDER) else None


def _pid_alive(pid: int) -> bool:
    """Does a process with this id exist? #337 · a lease held by another
    process sharing the spool file vouches for the wait only while that
    process does."""
    if os.name == "nt":
        import ctypes
        kernel32 = ctypes.windll.kernel32                     # type: ignore[attr-defined]
        handle = kernel32.OpenProcess(0x1000, False, pid)     # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == 259                          # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _keys_phrase(keys) -> str:
    """``event_metadata['a'] / event_metadata['b']`` — the keys, for a human.

    The warning is the ONLY operator-facing signal on this path, so it names the
    field that was actually refused. It used to say "rejected ruleset
    provenance" whatever had been dropped, which sent an operator to upgrade a
    backend over a key that backend had never been asked about.
    """
    return " / ".join("event_metadata[%r]" % k for k in keys)


def _refused_attributions(resp, body) -> tuple:
    """Which of THIS batch's ``system_id`` values the refusal actually NAMES.

    🔴 THE LATCH SPLIT, AND THE WHOLE REASON R3 IS NOT ONE MORE LADDER RUNG.

    R2 answers a RETIRED or FOREIGN system with the same "unsupported fields"
    phrase a capability refusal uses, and it had to: that phrase is the only one
    :func:`_rejects_unsupported_fields` recognises, and a message this module
    does not recognise means no strip-and-retry, then ``raise_for_status``, then
    ``spool.retry`` re-queuing the whole batch forever. So the two refusals are
    indistinguishable by status and by phrase — but not by CONTENT:

    * a SEMANTIC refusal names the offending id, because a human has to be told
      WHICH of their systems was retired;
    * a CAPABILITY refusal cannot, because the backend that sends it has never
      heard of the key.

    Read as capability, one retired system would latch ``system_id`` off for
    the whole ENDPOINT for 900 seconds — every healthy system's events included
    — and those rows are chain-bound, so the attribution would be permanently
    absent from the evidence rather than merely delayed. That is #256, and it is
    the defect this function exists to prevent rather than one it fixes.

    🔴 TWO CONDITIONS, AND NEITHER IS SUFFICIENT ALONE. R3 shipped with only the
    second and that was WRONG about which case is the unlucky one:

    1. ``detail`` IS A JSON STRING, not a list. This is the structural fact that
       separates the two layers, and it is a property of how each is RAISED
       rather than of how either is worded:

         * the ownership refusals are ``HTTPException(422, detail="…")``, and
           FastAPI serialises that as ``{"detail": "<the sentence>"}``;
         * every capability and value refusal comes out of a pydantic validator
           as ``RequestValidationError``, which is ALWAYS a list of error
           objects — including through ``main._validation_error_handler``, whose
           redaction keeps ``type``/``loc``/``msg`` per error and therefore
           keeps the shape.

       Measured against the running app rather than inferred: str for both
       ownership refusals, list for the unknown key, for
       ``system_id is not an AI system id`` and for the two ``policy_tag_raw``
       value errors. Guarded at the source by
       ``test_the_two_refusal_layers_have_different_detail_SHAPES``.

    2. THE SPELLING IS ONE THIS BATCH ACTUALLY SENT. Kept from R3, and still
       carrying its own weight: it is what stops a refusal about somebody else's
       id, or a reworded sentence, from being acted on.

    ⚠ WHY THE FIRST CONDITION IS NOT OPTIONAL, AND WHY "an unrelated 422 that
    happens to quote an id back" WAS THE WRONG WAY ROUND. FastAPI's STOCK
    ``RequestValidationError`` handler puts the rejected value in ``input`` —
    for a list body, the whole event — so a capability refusal about a
    completely different unknown key comes back carrying our own live
    ``system_id`` verbatim. ``main._validation_error_handler`` strips that, and
    it only exists from 2026-08-25: EVERY older deployment echoes, and that
    population includes the frozen production one. So the coincidence is the
    DEFAULT, not the accident.

    What that cost was never lost evidence and never a false latch — the
    direction R3 reasoned about was right — it was a FALSE RECEIPT: a row
    stamped ``system_id_refused`` and an operator warning saying "retired or not
    declared" about a live, healthy system, on every batch, for as long as that
    backend runs. On a product whose claim is that its evidence is honest, that
    is the harm.

    ⚠ THE SHAPE CHECK IS NOT REDUNDANT WITH READING ``detail`` RATHER THAN THE
    WHOLE BODY, though it is close, and the distance is worth stating. Against
    the two shapes FastAPI itself produces — a list of error objects, redacted
    or echoing — ``spelling in detail`` is False anyway, because ``in`` over a
    list of dicts compares whole elements. What the check buys is every OTHER
    shape: a ``detail`` that is an object KEYED by the id, or a bare list OF
    ids, where membership WOULD match. Those come from a self-hosted error
    handler or a proxy, not from us, and "a shape we do not recognise" has to
    land on the older, coarser answer rather than on a guess.

    ⚠ FAIL SAFE, UNCHANGED IN DIRECTION. An unreadable body, a body that is not
    JSON, a body that is not an object, a ``detail`` that is not a string, or no
    id of ours inside it -> ``()`` -> the caller falls through to the ladder,
    strips endpoint-wide and latches, which is exactly what 1.13.0 did. Every
    way of being unsure lands on the older, coarser answer, so the worst case is
    never worse than the previous release.

    Returns the spellings in batch order, deduped.
    """
    if not _rejects_unsupported_fields(resp):
        return ()
    try:
        detail = json.loads(resp.text).get("detail")
    except Exception:                        # noqa: BLE001 — a body we cannot read
        return ()
    # A LIST is a pydantic validation error: the allowlist, or a value refusal.
    # Neither is about a particular system, and both can quote one back.
    if not isinstance(detail, str):
        return ()
    named = []
    for event in body:
        metadata = event.get("event_metadata")
        if not isinstance(metadata, dict):
            continue
        spelling = metadata.get("system_id")
        if (isinstance(spelling, str) and spelling not in named
                and spelling in detail):
            named.append(spelling)
    return tuple(named)


def _drop_attribution(body: list, spellings) -> list:
    """Remove ``system_id`` from the rows carrying ``spellings``; their indices.

    PER ROW, not per batch, which is the entire difference from
    :func:`_strip_provenance`. Ten events from a healthy system beside one from
    a system somebody retired last week must lose nothing, and the returned
    indices are what lets the receipt say so — a marker on a row it cannot be
    true of means nothing at all.
    """
    wanted = set(spellings)
    dropped = []
    for index, event in enumerate(body):
        metadata = event.get("event_metadata")
        if isinstance(metadata, dict) and metadata.get("system_id") in wanted:
            del metadata["system_id"]
            dropped.append(index)
    return dropped


def _rungs_in(event) -> tuple:
    """Which rungs this ONE event is carrying, in ladder order.

    Captured BEFORE anything is stripped, and intersected at ack time with what
    the batch actually lost. Both halves are needed: a row can carry a rung the
    batch never had to drop, and a batch can drop a rung this row never held.

    Per row rather than per batch because ``spool.ack`` writes one receipt to
    every row it is handed. A batch-wide flag stamped ``foxy_degraded`` onto
    clean observe rows that carried nothing — and a marker appearing on rows it
    cannot be true of means nothing at all.
    """
    metadata = event.get("event_metadata")
    if not isinstance(metadata, dict):
        return ()
    return tuple(name for name, keys, _why in _DEGRADE_LADDER
                 if any(key in metadata for key in keys))


def _strip_provenance(body: list, keys=_ALL_DEGRADE_KEYS) -> bool:
    """Remove ``keys`` in place; True if anything was actually removed.

    The return value is what makes each retry safe: if nothing was stripped, the
    resend would be byte-identical to the request that just failed, so the
    caller must not make it. That turns "retry" into a real bound rather than a
    comment, and it is what stops the escalation below spending a POST per rung
    on a batch that carries none of them.

    ``keys`` defaults to every key this module can drop, which is the question
    "what could we possibly remove?" rather than any one rung. The flush loop
    passes a single rung, because stripping more than the backend refused is how
    a typed-tag rejection came to cost unrelated rows their provenance.
    """
    removed = False
    for event in body:
        metadata = event.get("event_metadata")
        if not isinstance(metadata, dict):
            continue
        for key in keys:
            if metadata.pop(key, None) is not None:
                removed = True
    return removed


_DISPATCHER = AsyncDispatcher()


def submit(cfg: FoxyConfig, payload: dict, wait: bool = False):
    """Persist an event before returning; optionally wait for a server receipt."""
    return _DISPATCHER.submit(cfg, payload, wait=wait)


def note_egress_stop(cfg: FoxyConfig, client_id: str) -> None:
    """L56 · count one record the egress check stopped, in the spool ``cfg`` names, for ``client_id``'s next
    record. No row is written and no sequence number is taken (A5)."""
    _DISPATCHER._spool_for(_DISPATCHER._register(cfg)).add_egress_stop(client_id)


def resume(cfg: FoxyConfig) -> None:
    _DISPATCHER.resume(cfg)


def health(cfg: FoxyConfig | None = None) -> dict:
    """Is delivery working, for the shared dispatcher this process uses?

    ⚠ ``cfg`` IS NOT OPTIONAL DECORATION. ``foxy doctor`` runs in a FRESH
    process, where the module dispatcher has submitted nothing and knows no
    paths — so without a config it would report a clean bill of health while a
    month-old backlog sat in the spool file the customer's application uses.
    Passing a config points the readout at the spool that config names, which is
    the whole scenario: restart the process, and the backlog is still there.

    Local-only. See ``AsyncDispatcher.health``.
    """
    if cfg is None:
        return _DISPATCHER.health()
    # #412 · the config names the key, so rows enqueued under it are this
    # process's to deliver, not "awaiting a key" — `foxy doctor` would
    # otherwise report every row in the spool as belonging to someone else.
    # 🔴 iris-b1b rework 2 · C1 · ANSWERED BY FINGERPRINT, NOT BY HOLDING THE
    # KEY. This used to `hold_key(...)` first, and the readout's own open then
    # migrated with the key held and blanked a batch: `foxy doctor` took a
    # 1,000-row spool to 750 keys at 7fde74b, owed a compaction, and reported
    # that debt as a red line of its own making. A readout delivers nothing,
    # so it blanks nothing — the G1 rule `foxy spool status` already follows.
    # A delivering application holds its key through `resume`/`submit`, and
    # that path is unchanged.
    path = cfg.spool_path or None
    _DISPATCHER._spool_settings.setdefault(
        path, {"max_rows": cfg.spool_max_rows, "receipt_ttl": cfg.spool_receipt_ttl})
    configured = (key_ref(_endpoint(cfg), cfg.api_key),) if cfg.api_key else ()
    return _DISPATCHER.health({path}, configured=configured)
