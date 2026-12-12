"""Login-attempt recording (Phase 5 · 5K) and the new-device question (#361).

`record()` is best-effort — never breaks the login flow. Success is attributed
to the resolved user's org; a failure on an unknown email is recorded
platform-level (org_id NULL).

── #361 · THE NEW-DEVICE QUESTION HAS ITS OWN MEMORY NOW ──────────────────────

`is_new_device` used to answer from `login_events`, and #358 purges that table
at 30 days, so a single-device customer returning after a month got NO "New
sign-in" email — attacker or not (measured 1 → 0). Staff had the same shape at
365 days through `staff_sessions`. Owner decision 2026-09-20 (option A): a
device fingerprint with its own retention, 12 months from last seen,
independent of the sign-in log, holding no raw IP and no raw user-agent.

What is stored per device: `sha256(pepper ‖ ua_family ‖ ip_class)`. ua_family
is the bounded user-agent string the old answer already compared (`[:256]` for
customers, `[:400] or None` for staff — kept exactly, so the fingerprint
agrees with what the old answer would have said about the same browser).
ip_class is the /24 for IPv4 and the /48 for IPv6 — the network, never the
address, so a phone moving between two cell towers inside one carrier block is
the same device and one moving to a different network is not. The pepper is
DEVICE_PEPPER (falling back to API_KEY_PEPPER with a warning), so a stolen
table cannot be brute-forced across the small UA × /24 space. Nothing here
reads the SDK, geolocates, or runs in the browser: it is the server's view.

Two rules survive from the old answer: the first-ever sign-in is NOT a new
device (the person is sitting right there having just created the account),
and the question is asked BEFORE this sign-in is recorded. One edge is stated
rather than hidden: a user every one of whose devices is older than 12 months
is treated as first-ever — no alert, row inserted. `login_events` is no longer
consulted for this question; it keeps its 30 days for its other readers.
"""

from __future__ import annotations

import hashlib
import ipaddress
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select, text

from .auth import hash_key
from .config import get_settings
from .ip_allow import client_ip
from .models import KnownDevice, LoginEvent, StaffSession
from .user_notifications import _UA_BROWSERS, _UA_PLATFORMS

#: The window a fingerprint counts as "known". Owner decision 2026-09-20: 12
#: months. `config.known_devices_retention_days` is the purge's number; the
#: test test_known_devices_purge_at_twelve_months pins both to 365 so the answer
#: and the purge cannot drift apart silently.
KNOWN_DEVICE_DAYS = 365

def _pepper() -> bytes:
    """DEVICE_PEPPER, or API_KEY_PEPPER. The fallback is announced ONCE, AT
    STARTUP, by `config.Settings` (both services build one) — not here, where
    the worker would never reach it and the API would say it only on the
    first sign-in after boot."""
    s = get_settings()
    return (s.device_pepper or s.api_key_pepper).encode("utf-8")


def ip_class(ip: str | None) -> str:
    """The /24 (v4) or /48 (v6) the address sits in, as text; "" when unparsable.

    Never the address: a fingerprint over the full IP would change on every
    DHCP lease and would store, hashed, exactly the thing the record of
    processing promises this table does not hold."""
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return ""
    # An IPv4 client behind a dual-stack proxy arrives as ::ffff:a.b.c.d; as an
    # IPv6 address that is inside ::/48, which would fold every such client
    # into one class. It is the IPv4 address it wraps.
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    bits = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network(f"{addr}/{bits}", strict=False))


def device_fingerprint(ua_family: str | None, ip: str | None) -> str:
    """sha256(pepper ‖ ua_family ‖ ip_class), hex. The pepper goes first and the
    fields are NUL-separated so no pair of inputs can be re-split into another."""
    h = hashlib.sha256()
    h.update(_pepper())
    h.update(b"\x00")
    h.update((ua_family or "").encode("utf-8"))
    h.update(b"\x00")
    h.update(ip_class(ip).encode("utf-8"))
    return h.hexdigest()


def _answer(db, owner_filter, insert_kwargs: dict, fingerprint: str) -> bool:
    """The shared decision over `known_devices`.

    known = this owner's rows with last_seen inside the window.
      none      → first-ever (or everything expired): insert, not new.
      match     → bump last_seen, not new.
      otherwise → insert, NEW.
    """
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=KNOWN_DEVICE_DAYS)
    known = db.execute(
        select(KnownDevice).where(owner_filter, KnownDevice.last_seen >= since)
    ).scalars().all()
    for row in known:
        if row.fingerprint == fingerprint:
            row.last_seen = now
            db.commit()
            return False
    _upsert(db, fingerprint, now, **insert_kwargs)
    return bool(known)


def _upsert(db, fingerprint: str, now, *, user_id=None, org_id=None, staff_user_id=None) -> None:
    """Insert the device, or bump `last_seen` if a concurrent sign-in from the
    same device got there first: `_answer` is read-then-insert, and two
    overlapping sign-ins from one new device would otherwise both insert and
    both alert. The partial unique indexes of 0077 are the conflict targets."""
    if staff_user_id is not None:
        target = "(staff_user_id, fingerprint) WHERE staff_user_id IS NOT NULL"
    else:
        target = "(user_id, fingerprint) WHERE user_id IS NOT NULL"
    db.execute(text(
        "INSERT INTO known_devices (id, org_id, user_id, staff_user_id, fingerprint, first_seen, last_seen) "
        "VALUES (:id, :org_id, :user_id, :staff_user_id, :fp, :now, :now) "
        f"ON CONFLICT {target} DO UPDATE SET last_seen = EXCLUDED.last_seen"),
        {"id": uuid.uuid4(), "org_id": org_id, "user_id": user_id,
         "staff_user_id": staff_user_id, "fp": fingerprint, "now": now})
    db.commit()


def is_new_device(db, user, user_agent: str | None, ip: str | None = None) -> bool:
    """True when this user has a known device inside the window, and this
    browser-on-this-network is not one of them — the question behind the
    new-device alert (P3 §3). Answered from `known_devices` only.

    Call BEFORE `record()` for the current login. `record()` no longer feeds
    this answer, but the order still documents which sign-in is being judged.
    """
    ua = (user_agent or "")[:256]
    return _answer(
        db, KnownDevice.user_id == user.id,
        {"user_id": user.id, "org_id": user.org_id},
        device_fingerprint(ua, ip))


def is_new_staff_device(db, staff_user_id, user_agent: str | None,
                        ip: str | None = None) -> bool:
    """The staff equivalent, answered from `known_devices` first.

    ⚠ FALLBACK FOR STAFF WHO PREDATE MIGRATION 0077 (2026-09-21). A staff user
    who has signed in before but has no fingerprint yet would otherwise read as
    first-ever on their next sign-in — silent even from a stranger's browser.
    So, ONLY when the user has no `known_devices` row at all, the old answer is
    consulted once: `staff_sessions` (365-day retention, revoked rows included —
    revoking a session does not make the browser unfamiliar). This sign-in's
    fingerprint is stored either way, and from then on the table answers.
    Drop this fallback after 2027-09-21: by then every staff row that predates
    0077 is either fingerprinted or expired out of `staff_sessions`.
    """
    ua = (user_agent or "")[:400] or None
    fp = device_fingerprint(ua, ip)
    has_any = db.execute(
        select(KnownDevice.id).where(KnownDevice.staff_user_id == staff_user_id).limit(1)
    ).first()
    if has_any is None:
        same_ua = (StaffSession.user_agent.is_(None) if ua is None
                   else StaffSession.user_agent == ua)
        seen_any = db.execute(
            select(StaffSession.id).where(
                StaffSession.staff_user_id == staff_user_id).limit(1)).first()
        seen_this = db.execute(
            select(StaffSession.id).where(
                StaffSession.staff_user_id == staff_user_id, same_ua).limit(1)).first()
        _upsert(db, fp, datetime.now(timezone.utc), staff_user_id=staff_user_id)
        return seen_any is not None and seen_this is None
    return _answer(db, KnownDevice.staff_user_id == staff_user_id,
                   {"staff_user_id": staff_user_id}, fp)


# ── #439 (IR-18) · the sign-in log's coarse view ──────────────────────────────────────────────────────────
#: What an unrecognised but non-empty user agent is called — the dashboard's own word
#: for a device it cannot name. NEVER the string itself: that would be the plain user
#: agent under another name.
UNKNOWN_DEVICE = "unknown device"


def ua_family(user_agent: str | None) -> str | None:
    """Browser + OS, no versions — "Chrome on Windows", "Safari on iPhone" — in the words
    the dashboard's `_histDevice` and the new-device email (`user_notifications.
    describe_device`) already use, from the same token tables. None when there is no user
    agent; `UNKNOWN_DEVICE` when neither a browser nor a platform is recognised.

    ⚠ NOT the known-device fingerprint's `ua_family`, which is the raw user agent cut to
    256 characters (`is_new_device`). That input is deliberately untouched: changing it
    would re-alert every device every customer has."""
    ua = (user_agent or "").strip()
    if not ua:
        return None
    browser = next((name for token, name in _UA_BROWSERS if token in ua), None)
    platform = next((name for token, name in _UA_PLATFORMS if token in ua), None)
    if browser and platform:
        return f"{browser} on {platform}"
    return browser or platform or UNKNOWN_DEVICE


def coarse_fields(ip: str | None, user_agent: str | None) -> dict:
    """The four values a sign-in row stores instead of its plain IP and user agent.

    `hash_key` is the pseudonym `traffic_events` uses (HMAC-SHA256 under the current
    pepper), so the offender list can still count repeat attempts from one address. An
    empty value is no value: nothing is hashed or classed."""
    ip = (ip or "").strip() or None
    ua = user_agent or None
    return {"ip_hash": hash_key(ip) if ip else None,
            "ua_hash": hash_key(ua) if ua else None,
            "ip_class": (ip_class(ip) or None) if ip else None,
            "ua_family": ua_family(ua)}


def coarse_view(row) -> tuple:
    """(ip_class, ua_family) of a stored row, for every reader. #443 · 0094 dropped the
    plain values the rows from before 0084 held, and with them the branch that derived
    the class and family from those."""
    return row.ip_class, row.ua_family


def latest():
    """Cutover-security rework 1 SR2 · when a sign-in row last happened: its latest try (`last_attempt_at`, set on
    every row an old desktop app's refused sign-ins write, from the first try, and moved by each try folded into it
    from the same address that day), else its only one (`created_at`, on the rows every other path writes).
    Every reader that orders sign-ins by recency, or keeps a time window, reads this, so a row folded over a day
    reads as recent as its last try."""
    return func.coalesce(LoginEvent.last_attempt_at, LoginEvent.created_at)


def event(request, email: str, success: bool, user=None, *, org_id=None, user_id=None) -> LoginEvent:
    """#439 · one sign-in row, with the hash and the coarse class of the IP and user agent, never the plain
    values: `ip` and `user_agent` stay NULL on every row written from 0084 on. Built, not added: `record` adds and
    commits it; S1's refused old-app window (`handoff_refusals.record`) adds it inside its own transaction.
    L27 rework 2 · `org_id` and `user_id` name the row without a user object: a refused company sign-in for someone not
    yet a member names its workspace alone, and a refusal whose transaction was rolled back passes the ids it kept."""
    return LoginEvent(
        email=email,
        org_id=(user.org_id if user is not None else org_id),
        user_id=(user.id if user is not None else user_id),
        success=success,
        **coarse_fields(client_ip(request)[:64],
                        (request.headers.get("user-agent") or "")[:256]),
    )


def record(db, request, email: str, success: bool, user=None, *, org_id=None, user_id=None) -> None:
    """One sign-in row (`event`), best-effort: a failure here never breaks the sign-in it records."""
    try:
        db.add(event(request, email, success, user, org_id=org_id, user_id=user_id))
        db.commit()
    except Exception:
        db.rollback()
