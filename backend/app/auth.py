"""Bearer-key authentication + per-request tenant scoping (RLS).

Resolves the org from `Authorization: Bearer <key>` by hashing the key and
matching `organizations.api_key_hash`, then sets the `app.current_org` GUC for
the current transaction via `set_config(..., true)` (the function form of
`SET LOCAL`, which — unlike bare `SET` — accepts a bound parameter safely).
Every subsequent query on this session is then filtered by the RLS policy.
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import logging
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy import and_, create_engine, or_, select, text, update
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import set_committed_value

from . import billing_state, ip_allow
from .config import get_settings
from .db import get_db
from .models import ApiKey, Organization, StaffSession, StaffUser, User, UserSession

log = logging.getLogger("foxy.auth")


def _bearer_token(authorization: str) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing or malformed bearer token")
    return authorization.split(" ", 1)[1].strip()


def hash_key(token: str) -> str:
    """HMAC-SHA256(server pepper, key) — the way new keys are stored/matched.
    The pepper is a server-side secret (not in the DB), so a DB leak alone can't
    recover a usable key. Shared by require_org, routers/keys, and seed_org."""
    pepper = get_settings().api_key_pepper.encode("utf-8")
    return hmac.new(pepper, token.encode("utf-8"), hashlib.sha256).hexdigest()


# ── #417 (IR-12) · a rotatable pepper ─────────────────────────────────────────
# `hash_key` above is UNCHANGED: it is the current pepper, the hash every writer
# stores, and what the traffic, consent and leads pseudonyms use. What is new is
# on the READ side — a presented key may still be stored under the one PREVIOUS
# pepper while a rotation is open — and a name for each pepper, so a row can say
# which one made its hash.

#: What a pepper's id is derived under. NEVER change it: every stamped
#: `api_keys.pepper_id` was derived with this label, and a new one would make
#: every key read as "unknown" to `app.pepper_status`.
_PEPPER_ID_LABEL = b"foxy-audit api-key pepper id v1"


def pepper_id(pepper: str) -> str:
    """The name a pepper goes by in `api_keys.pepper_id`: HMAC-SHA-256(pepper,
    a fixed label), first 16 hex characters. DERIVED, never configured, so it
    cannot drift from the pepper it names; neither the pepper nor a plain hash
    of it. Like every HMAC under the pepper already in the database, it could
    confirm a GUESSED pepper — which is why a pepper is generated at random."""
    return hmac.new(pepper.encode("utf-8"), _PEPPER_ID_LABEL, hashlib.sha256).hexdigest()[:16]


def current_pepper_id() -> str:
    """The id every newly written `api_keys` row records."""
    return pepper_id(get_settings().api_key_pepper)


def under_previous_pepper(message: str) -> list[str]:
    """HMAC-SHA-256 of `message` under PREVIOUS_API_KEY_PEPPER, as a list: empty
    when no rotation is open. What a LOOKUP adds to the current pepper's hash —
    never what anything writes."""
    previous = get_settings().previous_api_key_pepper
    if not previous:
        return []
    return [hmac.new(previous.encode("utf-8"), message.encode("utf-8"),
                     hashlib.sha256).hexdigest()]


def candidate_key_hashes(token: str) -> list[str]:
    """Every hash a presented key may be stored under: the CURRENT pepper's
    first (`hash_key`), then the PREVIOUS pepper's while a rotation is open.
    With no previous pepper this is `[hash_key(token)]`, and every match is
    exactly the one it was before #417."""
    return [hash_key(token), *under_previous_pepper(token)]


def unusable_legacy_hash() -> str:
    """#580 · what a writer puts in `organizations.api_key_hash` (NOT NULL, legacy) for a key that has its own
    `api_keys` row: the SHA-256 of 32 random bytes nobody holds, so the column authenticates nothing. Signup, Google
    sign-up, regeneration and rotation wrote the new key's own plain SHA-256 there, a second way in beside its row
    (#500 refused it at request time). Checkout and the processor provisioning always wrote this."""
    return hashlib.sha256(secrets.token_bytes(32)).hexdigest()


def org_for_plaintext_key(db: Session, token: str) -> Organization | None:
    """The workspace a plaintext key names, for an operator's script (`scripts/verify_chain.py`,
    `scripts/verify_anchor.py`), by `require_org`'s matching (`_key_owner`). #605 · it skipped the row's expiry and
    #500's dead-row refusal. No workspace hold, limiter, stamp, re-hash or RLS scope: an operator may verify a
    suspended workspace's chain."""
    return _key_owner(db, token, candidate_key_hashes(token))[0]


def _key_owner(db: Session, token: str, candidates: list[str]) -> tuple[Organization | None, ApiKey | None]:
    """The workspace a presented key names, and its `api_keys` row when it matched by one: (1) an active, unexpired
    row under any candidate pepper (the peppered multi-key model), else (2) the legacy plain-SHA-256
    `organizations.api_key_hash`, which a key with a dead row never reaches (#500, below). (None, None) when the key
    names nothing. Matching only: the caller applies the holds, the stamp and the scope."""
    key_row = db.execute(
        select(ApiKey).where(
            ApiKey.key_hash.in_(candidates), ApiKey.status == "active"
        )
    ).scalar_one_or_none()
    # An expired key authenticates no one — fall through to a 401 (never silently
    # succeed). Expiry is optional (NULL = never expires).
    if key_row is not None and key_row.expires_at is not None \
            and key_row.expires_at < datetime.now(timezone.utc):
        key_row = None
    if key_row is not None:
        org = db.get(Organization, key_row.org_id)
        if org is not None:
            return org, key_row

    legacy_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    org = db.execute(
        select(Organization).where(Organization.api_key_hash == legacy_hash)
    ).scalar_one_or_none()
    if org is None:
        return None, None
    # #500 · A KEY WITH A ROW IS DECIDED BY ITS ROW. Signup, Google sign-up and regeneration wrote one plaintext as
    # the peppered "primary" row AND as this column (since #580 they write `unusable_legacy_hash()`; columns written
    # before keep their key until the Database wave), and revoking the row never touched the column, so a revoked (or
    # expired) key lived on here: it ingested, minted a hand-off and rotated itself back to life. The column cannot
    # be repointed at revoke time, because nothing there knows which row's plaintext made it. Here the plaintext is
    # in hand: a row under any candidate pepper that the peppered path above did not accept is a dead key. Only keys
    # with no row at all (pre-A2, still sent by 1.11.0 SDKs) authenticate by the column alone.
    #
    # The security review of #500: a dead row is never re-hashed, so once a pepper rotation is RETIRED no candidate
    # finds it. Its display prefix (`key[:11] + "…" + key[-4:]`, how every writer stores it) is under no pepper: in
    # this workspace, a revoked or expired row with this key's prefix refuses it too. A live row never does, so a
    # live primary under a retired pepper still reaches its workspace by the column, as before #500 (a primary minted
    # since #580 does not: like every other key with a row, it is retired with its pepper). The prefix is
    # 28 bits of the key, hence the workspace scope. #580 (L22 rework 1) · no migration clears such a column: it cannot
    # tell this row from one the current pepper finds. `_rehash` clears it once the key has authenticated by its row.
    now = datetime.now(timezone.utc)
    if db.execute(select(ApiKey.id).where(or_(
            ApiKey.key_hash.in_(candidates),
            and_(ApiKey.org_id == org.id, ApiKey.key_prefix == token[:11] + "…" + token[-4:],
                 or_(ApiKey.status != "active", ApiKey.expires_at < now)),
    )).limit(1)).first() is not None:
        return None, None
    return org, None


@functools.lru_cache(maxsize=4)
def _rehash_engine(database_url: str):
    """A connection for `_rehash` that is not the request pool's: the request already holds one from that pool,
    and a second from it per request let concurrent requests exhaust the pool while a rotation was open (code
    review of L22). Its own pool is two connections and waits a second at most: a re-hash that finds it busy is
    skipped, logged, and done on a later use, so a rotation never adds more than two connections per process.
    Keyed by the URL, so it follows the settings it is given. It pings a connection before use, as `db.py`'s
    engine does (MAIN's gate of L22)."""
    return create_engine(database_url, pool_size=2, max_overflow=0, pool_timeout=1, pool_pre_ping=True, future=True)


#: How long `_rehash` waits for a row another transaction holds before it gives up (MAIN's gate of L22): another
#: request's uncommitted `last_used_at` stamp holds the key's row for that request's whole transaction.
REHASH_LOCK_TIMEOUT = "1s"


def _rehash(key_row: ApiKey, current_hash: str, org: Organization | None = None, token: str | None = None) -> None:
    """#417 · RE-HASH ON USE: a key still under the previous pepper moves onto the current one, and the row records
    which pepper that is. Only where either differs, so a key already current changes nothing.

    #580 (L22 rework 1, MAIN's gate) · and then, in a transaction of its own, a workspace whose
    `organizations.api_key_hash` is the plain SHA-256 of this very key (the pre-L17 writers put it there) gets
    `unusable_legacy_hash()`: the key has just authenticated by its row, so the column is a second way in nobody
    needs. One write per workspace, ever: the UPDATE matches only that value. A migration cannot do this safely (it
    knows neither pepper, so it cannot tell this row from one under a retired pepper, whose only way in is that
    column).

    #605 · in its OWN short transaction. It rode the request's uncommitted write before, and `get_db` never commits
    a read, so a key that only reads (an export, a verify, the desktop's pages) never moved, and retiring the previous
    pepper ended it. Two requests re-hashing one key at once write the same values. It runs before the request's own
    stamp is written (the request's session does not autoflush), so the request holds no lock it could wait
    on, and on a connection of its own (`_rehash_engine`), never a second one from the request pool. A row another
    transaction holds is waited on for `REHASH_LOCK_TIMEOUT` at most.
    Authentication never depends on it: a failure is logged, and the key re-hashes on a later use.

    The move and the clear are two transactions (code review of the rework): sharing one, a workspace row another
    request held (an ingest's key-share lock) rolled the move back with the clear, and the two locks taken in that
    order could deadlock a request that takes them the other way. The clear runs only once the row is on the current
    pepper, so a row whose move was held up keeps the column, its way in should the previous pepper go first.

    The clear never waits (MAIN's gate of L22 rework 1): `api_key_hash` is UNIQUE, so writing it takes the workspace
    row FOR UPDATE, which every open insert into a table that references the workspace blocks (they hold FOR KEY
    SHARE). In a workspace that ingests without pause it would wait out `REHASH_LOCK_TIMEOUT` on most requests and log
    each time. It takes the row with SKIP LOCKED instead: a busy row is left, silently, for a later use."""
    current_id = current_pepper_id()
    move = key_row.key_hash != current_hash or key_row.pepper_id != current_id
    plain = hashlib.sha256(token.encode("utf-8")).hexdigest() if token is not None else None
    clear = org is not None and plain is not None and hmac.compare_digest(org.api_key_hash or "", plain)
    if not (move or clear):
        return
    # L28 · #613 · ONE CONNECTION, TWO TRANSACTIONS: the move and the clear each checked one out of the two-connection
    # pool, so a rotation could wait on the pool, the move's lock and the pool again. Still two transactions (a refused
    # clear must not roll the move back), one after the other on this connection.
    try:
        own = _rehash_engine(get_settings().database_url).connect()
    except Exception:                       # noqa: BLE001 (authentication must not fail on the re-hash)
        log.warning("no connection to re-hash API key %s; it moves on a later use", key_row.id, exc_info=True)
        return
    with own:
        if move:
            try:
                _in_own_transaction(own, update(ApiKey).where(ApiKey.id == key_row.id)
                                    .values(key_hash=current_hash, pepper_id=current_id))
            except Exception:               # noqa: BLE001 (authentication must not fail on the re-hash)
                log.warning("could not move API key %s onto the current pepper; it moves on a later use",
                            key_row.id, exc_info=True)
                return
            # What the database now holds, set without marking the row dirty: the request's own write is the stamp
            # alone.
            set_committed_value(key_row, "key_hash", current_hash)
            set_committed_value(key_row, "pepper_id", current_id)
        if not clear:
            return
        unusable = unusable_legacy_hash()
        free = (select(Organization.id)
                .where(Organization.id == org.id, Organization.api_key_hash == plain)
                .with_for_update(skip_locked=True).scalar_subquery())
        try:
            cleared = _in_own_transaction(own, update(Organization).where(Organization.id == free)
                                          .values(api_key_hash=unusable))
        except Exception:                   # noqa: BLE001 (authentication must not fail on the clear)
            log.warning("could not clear the legacy key hash of workspace %s; it is cleared on a later use", org.id,
                        exc_info=True)
            return
    if cleared == 1:
        set_committed_value(org, "api_key_hash", unusable)


def _in_own_transaction(conn, statement) -> int:
    """L28 · `_rehash`'s scaffolding, once: `statement` in a transaction of its own on `conn`, waiting
    `REHASH_LOCK_TIMEOUT` at most for a row another transaction holds; the rows it changed."""
    with conn.begin():
        conn.execute(text(f"SET LOCAL lock_timeout = '{REHASH_LOCK_TIMEOUT}'"))
        return conn.execute(statement).rowcount


#: L27 · #614 · the machine-readable word beside a dead session's sentence: the pages key on it, never on the words
SESSION_GONE_CODE = "session_gone"


class SessionGone(HTTPException):
    """A 401 for a session that is no more: the cookie names no live session, user or account. Its body is
    `{"detail": <the sentence>, "code": "session_gone"}` (main.py's handler, on the customer and the staff app), so
    the dashboard and the console send themselves to the sign-in on the code alone. The four sentences stay exactly
    as they were: the desktop reads "Session expired or revoked" verbatim (`foxy_client.SESSION_EXPIRED_DETAIL`).
    tests/test_l27_session_gone_raises.py holds every such 401 in `backend/app` to this class."""

    def __init__(self, detail: str) -> None:
        super().__init__(status_code=401, detail=detail)


def workspace_hold(org: Organization | None) -> str | None:
    """#592 · THE workspace hold, for every customer auth channel: why a workspace is closed to a sign-in or a key,
    or None. Gone (the row purged, or `deleted_at` set) or suspended. The sign-in doors (`auth_human.login`,
    `mfa_verify` and `redeem_handoff`, `auth_google.google_auth`, `sso.sso_callback`) each wrote it out by hand, and
    two differed: the redeem had no suspended check, and the password step let a purged row through."""
    if org is None or org.deleted_at is not None:
        return "This workspace has been deleted"
    if org.suspended:
        return "This workspace is suspended"
    return None


#: L33 · #618 · the machine-readable word beside a held workspace's sentence, as `session_gone` is beside a dead
#: session's: the dashboard sends itself to the sign-in on it, and the sign-in says the sentence
WORKSPACE_HELD_CODE = "workspace_held"


class WorkspaceHeld(HTTPException):
    """L33 · #618 · a 403 for a live session (or a key) whose workspace is held: its body is
    `{"detail": <the hold's sentence>, "code": "workspace_held"}` (main.py's handler, on the customer app). The
    sentences are unchanged: the desktop reads "This workspace is suspended" and "This workspace has been deleted"
    verbatim (`foxy_client.WORKSPACE_403_DETAILS`)."""

    def __init__(self, detail: str) -> None:
        super().__init__(status_code=403, detail=detail)


def _ensure_org_access(org: Organization | None) -> None:
    """Apply workspace-level holds to every customer auth channel (`workspace_hold`), as a 403 with its code."""
    why = workspace_hold(org)
    if why:
        raise WorkspaceHeld(why)


#: the workspace's IP allow-list refuses this address: the words every read and every sign-in door answer it in
IP_REFUSED_DETAIL = "Access from this IP is not allowed"


def ip_refused(request: Request, org: Organization) -> bool:
    """The workspace has an allow-list and this request's address is not on it (`ip_allow`)."""
    return bool(org.ip_allowlist) and not ip_allow.ip_allowed(
        ip_allow.client_ip(request), ip_allow.parse_allowlist(org.ip_allowlist))


def sign_in_refusal(request: Request, org: Organization | None) -> str | None:
    """L27 · #614 · why this workspace refuses a sign-in from this request, or None: it is held (`workspace_hold`),
    or its IP allow-list refuses the address. Every door that makes a customer session asks it after the credential
    and before it emails a code, spends a token, writes a link or creates a member: `auth_human.login` directly, and
    `mfa_verify`, `redeem_handoff`, `auth_google.google_auth` and `sso.sso_callback` through
    `auth_human._refuse_closed_sign_in` (which writes the allow-list refusal's failed row first); `_establish_session`
    asks again. Before L27 the allow-list was read only after the sign-in, so a refused address got a session that
    every read then answered 403."""
    return workspace_hold(org) or (IP_REFUSED_DETAIL if ip_refused(request, org) else None)


def _scope_org(db: Session, org_id) -> None:
    """Scope this transaction to `org_id` for RLS. Shared by both auth paths
    (machine key + human session) and the staff drill-down.

    Two transaction-local (SET LOCAL) steps, so both reset when the transaction
    ends and never leak across pooled connections:
      1. Set the `app.current_org` GUC the RLS policies read.
      2. `SET LOCAL ROLE foxy_app` — drop from the superuser (which BYPASSES
         FORCE RLS) to a confined, NOBYPASSRLS role so the policies actually
         apply. Staff cross-org paths never call this, so they stay superuser.
    The GUC is set FIRST, while still superuser, so the role switch can never
    interfere with establishing the scope."""
    db.execute(
        text("SELECT set_config('app.current_org', :oid, true)"),
        {"oid": str(org_id)},
    )
    _take_app_role(db)


def _leave_app_role(db: Session) -> None:
    """L44 · #639 · the transaction runs as the session's own role again (`SET LOCAL ROLE NONE`), as before
    `_take_app_role`. For a door that scoped one write and goes on before it has a session: a Google sign-up's terms
    acceptance (`auth_google._provision_google_org`). `app.current_org` stays set to that workspace; `_establish_session`
    scopes its own work after the commit."""
    if get_settings().db_app_role:
        db.execute(text("SET LOCAL ROLE NONE"))


def _take_app_role(db: Session) -> None:
    """`SET LOCAL ROLE <db_app_role>`, the second half of `_scope_org`, and the step the grading worker's probe
    runs on its own (#453, `probe_app_role`): one copy of the role name and its check."""
    role = get_settings().db_app_role
    if role:
        # Role name comes from trusted config, never user input; still constrain
        # it to a plain identifier before interpolating (SET ROLE can't bind).
        if not role.replace("_", "").isalnum():
            raise RuntimeError(f"invalid db_app_role: {role!r}")
        db.execute(text(f'SET LOCAL ROLE "{role}"'))


def probe_app_role(db: Session) -> None:
    """#453 · prove this connection's login role can take `db_app_role`, as every grading write-back will: the role
    step in a transaction of its own, rolled back whatever happens, so nothing is scoped or changed. Raises what
    the `SET ROLE` raises. With no role configured there is nothing to prove."""
    try:
        _take_app_role(db)
    finally:
        db.rollback()


def _verified(request: Request, org: Organization, key_id=None) -> None:
    """S5 (cutover-security) · who this request proved to be, for the rate limiter
    (`routers/logs._rate_limit_key`): the key's row id on the peppered path, the org on the legacy one. Written
    only after a key has matched, so a header the caller merely sent never chooses a bucket."""
    request.state.verified_org_id = org.id
    request.state.verified_key_id = key_id


def require_org(
    request: Request,
    authorization: str = Header(default=""),
    db: Session = Depends(get_db),
) -> Organization:
    """Machine auth for the SDK: `Authorization: Bearer <org_api_key>`. The key's
    `last_used_at` is stamped: this is a use of the key. See `_org_for_key`."""
    return _org_for_key(request, authorization, db, stamp=True)


def require_org_unstamped(
    request: Request,
    authorization: str = Header(default=""),
    db: Session = Depends(get_db),
) -> Organization:
    """`require_org` for a route a key reaches that is NOT a use of it (#584): the
    welcome page's terms acceptance, sent with the key signup just showed. The key
    pages read `last_used_at` as "used N minutes ago", so stamping it here marked
    every new key used before any SDK had called with it. Everything else is
    `require_org`'s, unchanged: the match, expiry, the workspace checks, the RLS
    scope, the limiter's key, and the pepper re-hash."""
    return _org_for_key(request, authorization, db, stamp=False)


def _org_for_key(request: Request, authorization: str, db: Session, *, stamp: bool) -> Organization:
    """The key's workspace, for `require_org` and `require_org_unstamped`.

    Precedence: (1) HMAC-with-pepper match against an *active* api_keys row
    (the new peppered multi-key model), else (2) legacy plain-SHA256 fallback
    against organizations.api_key_hash so seeded/pre-A2 keys keep working. A
    key upgrades to the peppered path on the next rotate/create.

    #417 · the peppered path matches by CANDIDATE hashes — the current
    pepper's, then the previous pepper's while a rotation is open — and moves a
    matched row onto the current pepper as it goes. The matching is
    `_key_owner`'s (shared with the operator scripts), the move `_rehash`'s."""
    token = _bearer_token(authorization)
    candidates = candidate_key_hashes(token)
    org, key_row = _key_owner(db, token, candidates)
    if org is None:
        raise HTTPException(status_code=401, detail="Invalid API key")
    _ensure_org_access(org)
    if key_row is not None:
        _rehash(key_row, candidates[0], org, token)
        # Best-effort usage stamp. NOT committed here: committing would end
        # the transaction and clear the transaction-local RLS GUC set below.
        # It persists on write endpoints (which commit); reads may drop it.
        if stamp:
            key_row.last_used_at = datetime.now(timezone.utc)
    _scope_org(db, org.id)
    _verified(request, org, key_row.id if key_row is not None else None)
    return org


# Paths that must stay reachable while the dashboard is locked (P3 §4.3).
# Getting this wrong bricks the product: lock somebody out of /v1/billing and they
# cannot add the card — or fix the payment — that would unlock them, and lock them
# out of /v1/auth and they cannot even sign out. These gates are DASHBOARD gates —
# SDK ingest authenticates with an API key and never passes through here, so
# neither a missing card nor a failed payment can cause a customer to silently
# lose audit evidence.
#
# P1 · THE RULE THIS TUPLE ENCODES, now that it has grown past "unbrick it":
#
#     A lock may withhold the SERVICE. It must never withhold the customer's
#     existing PROPERTY, or their means of removing the lock.
#
# The first three are the remedy half — a lock whose only cure sits behind the
# lock is a brick. The last three are the property half (register #49): evidence
# a customer has already recorded is theirs, and a billing state standing between
# them and their own ledger is the sharpest contradiction available on a product
# whose argument is *do not trust our dashboard, verify the evidence yourself*.
#
# Exactly what each new prefix catches, because this is `startswith` and a
# careless prefix is how a gate quietly disappears:
#
#   /v1/logs/export   ONE route, GET. It does NOT catch /v1/logs (the browsable
#                     list), /v1/logs/{seq}, /v1/logs/breaches, and — the one
#                     that matters — it does NOT catch POST /v1/logs/batch.
#                     Ingest never passed through here anyway: it authenticates
#                     with `require_org`, which does not call the gate, and its
#                     commercial gate is `capture_block` in logs.py, a different
#                     mechanism with a different answer. Both facts are guarded.
#   /v1/verify        TWO routes, both GET: /v1/verify and
#                     /v1/verify/hash/{chain_hash}. Recomputing your own chain is
#                     the product's central claim; a bill must not suspend it.
#                     Bounded at 50k rows inside `verify_chain` itself.
#   /v1/coverage      ONE route, GET. Without it "here is your evidence" is an
#                     unqualified claim — coverage is what says whether the
#                     export is complete.
#
# All three are pure reads; none writes a row. Nothing that mutates is exempt,
# and nothing that merely BROWSES is either — the ledger list, breaches, stats,
# analytics and usage stay behind the lock, because a convenience UI over the
# evidence is service, while leaving with the evidence and checking it without us
# is property.
#
# ⚠ All three authenticate through `resolve_org`, which takes the SDK Bearer key
# as well as the session cookie — and the Bearer path has never been gated. So a
# locked org could already reach every one of them with its own API key. What
# changes here is WHICH CREDENTIAL works, not what is reachable, which is why
# this widening is small: it removes an inconsistency rather than granting a new
# capability.
_GATE_EXEMPT = (
    # the remedy — without these the lock is a brick. `/v1/auth/` stays whole on
    # purpose (pre-paddle-B rework 1 was asked to say so here): a locked person
    # must still sign out, finish or reset MFA, and see and end their sessions,
    # and every one of those is under it. Narrowing it to a list of routes would
    # lock somebody inside a session they cannot end.
    "/v1/auth/", "/v1/billing/", "/v1/account/preferences",
    # P2 · remedy too, and it sat outside the prefix that carries the rest.
    # A customer locked BECAUSE of a payment could not look at the payment:
    # `/v1/invoices` is billing, but it is not under `/v1/billing/`, so P1's
    # sweep never covered it. Two routes, both GET, neither writes — checked,
    # not assumed. `/v1/invoices` catches the list and `/{id}/link`, and
    # nothing else: no other path on this API begins with it.
    #
    # `/{id}/link` makes an OUTBOUND call (`stripe.Invoice.retrieve`) once Stripe
    # is configured, so it is limited (10 a minute, #506) and answers 404 before
    # any call for a receipt Stripe never issued. Unconfigured, as here, its first
    # statement is the 503, before the DB read and before `import stripe`.
    "/v1/invoices",
    # the property — the customer's own evidence, and proving it is intact
    "/v1/logs/export", "/v1/verify", "/v1/coverage",
)

#: Exempt for GET ONLY (#251). `_GATE_EXEMPT` is a bare prefix match, so a path
#: there is exempt for every method — fine for tuples of pure reads, wrong for
#: `/v1/systems`, where the same prefix carries POST, PUT and `/retire`.
#: The inventory is the customer's own record of the systems their evidence is
#: attributed to: reading it is evidence access, like `/v1/logs/export`, and a
#: locked customer refused their own registry reads that as a bug rather than a
#: policy. Declaring or editing a system is service and stays behind the lock.
#: Checked against `request.method`, never the path alone.
#: L54 · `/v1/proof`, Live proof: the proof of the records the workspace holds (f5-live-proof.md, Amendment 1, 9),
#: here and not above (Amendment 2, R7) so a later route under its prefix is not exempt for every method.
#: L66 · `/v1/profile`, the Company profile and its history: the workspace's own declarations, read like the systems
#: they describe; saving one stays behind the lock (plans/l66-company-profile.md, Step 0 item 5).
_GATE_EXEMPT_READS = ("/v1/systems", "/v1/proof", "/v1/profile")


def _enforce_dashboard_gates(request: Request, org: Organization, user=None) -> None:
    """402 when this org's dashboard is locked, saying which condition applies.

    Distinct status from 401/403 on purpose: the SPA needs to tell "sign in again"
    apart from "you are signed in, we just need paying" — and only the second one
    should render the locked state rather than bouncing to the login screen.

    TWO independent conditions — a failed subscription and a missing card — both
    resolved by `billing_state.dashboard_lock`, which also decides which one to
    report when an org is in both. D1: the subscription lock is NOT behind
    `require_card_on_file`. They are separate decisions with separate switches
    (`subscription_lock_enabled`), because one is about collecting cards and the
    other is about being paid.

    The exempt-path check comes AFTER working out the lock, and stays that way:
    the escape hatches must be reachable in every locked state, not just the card
    one.

    ⚠ #262 · IT READS `scope["path"]`, NOT `request.url.path`. `request.url` is
    REBUILT from the client's `Host` header — `f"{scheme}://{host}{path}"` in
    starlette 0.49.3, the pin when this was measured (PYSEC-2026-161, fixed in
    1.0.1; the pin is 1.3.1 since 2026-09-11) — and re-parsed, so a
    `Host` carrying `/`, `?` or `#` moves the path boundary while ROUTING keeps
    using the raw scope path. Measured, not reasoned: `Host: testserver/v1/auth/`
    on `GET /v1/logs` made `request.url.path` == `/v1/auth//v1/logs`, this gate
    exempted it, and a billing-locked org got 200 instead of 402. It fails the
    other way too — a `Host` ending `#` truncates the path to `""`, which matches
    no exempt prefix, and that took `/v1/logs/export` (the evidence #49 says a
    lock may NEVER withhold) away from a locked customer.

    `scope["path"]` is the path the router dispatched on, so the gate and the
    dispatch cannot disagree — and that holds on any starlette version, which is
    why the fix does not depend on anyone keeping the pin moving forward.
    Guarded behaviourally by tests/integration/test_host_header_path_desync.py.
    """
    # L38 · #631 · `user`, the person asking: B2 offers the plans only to one who can buy (`billing_state.can_buy`)
    lock = billing_state.dashboard_lock(org, buyer=billing_state.can_buy(user))
    if lock is None:
        return
    if request.scope["path"].startswith(_GATE_EXEMPT):
        return
    if request.method == "GET" and request.scope["path"].startswith(_GATE_EXEMPT_READS):
        return
    raise HTTPException(status_code=402,
                        detail={"code": lock.reason, "message": lock.message})


def session_user(request: Request, db: Session) -> User:
    """🔴 #418 · THE LIVE-SESSION CHECK, AND THE ONLY PLACE A CUSTOMER COOKIE
    BECOMES A PERSON. `require_user` and `resolve_org`'s cookie path both call
    it; neither keeps a copy.

    The cookie is signed, not secret-bearing: anyone holding `SESSION_SECRET`,
    or a copy of a cookie, can present any `user_id`. What proves a session is
    the row its opaque token hashes to. So the user is returned only when ALL of
    these hold, and a 401 is raised otherwise:
      * the cookie carries both `user_id` and `session_token` — the "graceful"
        token-less path of P3 is gone: such a cookie is pre-P3 or forged;
      * the user exists and is not disabled;
      * a `user_sessions` row matches the token's hash and this user, is not
        revoked, and its `expires_at` is NULL or ahead — the 12-hour default and
        the 30-day remember-me are both that one column.
    MAIN reproduced what its absence cost at `6484b25`: a cookie revoked by
    `logout-all` read `/v1/logs` and its export and minted an admin handoff; a
    session past `expires_at` read the ledger; a cookie forged with the secret
    and no token (or an unknown one) read everything.

    ⚠ The row lookup runs UNDER THE TENANT'S RLS (`user_sessions` is
    org_isolation), so this scopes the transaction to the user's org first. The
    callers keep every gate of their own — org access, the dashboard gates, the
    IP allowlist — and their own `_scope_org`, which is idempotent; the gates
    read no table, so running them after the scope changes nothing they decide.

    "Session expired or revoked" is the detail the desktop matches to drop to its
    login screen (`foxy_client.SESSION_EXPIRED_DETAIL`), so every dead session
    says exactly that. `last_seen_at` is refreshed WITHOUT a commit: a commit
    would clear the SET LOCAL GUC (the api-key `last_used_at` pattern)."""
    user_id = request.session.get("user_id")
    if not user_id:
        raise SessionGone("Not authenticated")
    try:
        uid = uuid.UUID(str(user_id))
    except (ValueError, TypeError):
        raise SessionGone("Not authenticated") from None
    user = db.get(User, uid)
    if user is None:
        raise SessionGone("Session user no longer exists")
    if user.disabled:
        raise SessionGone("Account disabled")
    token = request.session.get("session_token")
    if not token:
        raise SessionGone("Session expired or revoked")
    _scope_org(db, user.org_id)
    sess = db.execute(
        select(UserSession).where(
            UserSession.token_hash == hash_session_token(token),
            UserSession.user_id == user.id,
            UserSession.revoked_at.is_(None),
        )
    ).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if sess is None or (sess.expires_at is not None and now >= sess.expires_at):
        raise SessionGone("Session expired or revoked")
    sess.last_seen_at = now
    return user


def require_user(request: Request, db: Session = Depends(get_db)) -> User:
    """Human auth for the dashboard: the user of a LIVE session (`session_user`),
    then this route's gates. Sets the same RLS GUC as require_org so tenant
    scoping is identical."""
    user = session_user(request, db)
    org = db.get(Organization, user.org_id)
    _ensure_session_org(org)
    _enforce_dashboard_gates(request, org, user)
    if ip_refused(request, org):
        raise HTTPException(status_code=403, detail=IP_REFUSED_DETAIL)
    _scope_org(db, user.org_id)
    return user


def _ensure_session_org(org: Organization | None) -> None:
    """L33 · #618 · a live session's workspace, held or gone, as a 403 with the hold's sentence and its code
    (`WorkspaceHeld`): the one answer `require_user` and `resolve_org`'s cookie path give. `resolve_org` answered it
    as a dead session (`session_gone`, "Not authenticated"), so a member of a suspended workspace landed on a bare
    sign-in with no word why. A row that is gone says it is unavailable, as `require_user` always has."""
    if org is None:
        raise WorkspaceHeld("This workspace is unavailable")
    _ensure_org_access(org)


def require_role(role: str):
    """Dependency factory — gate a route on the logged-in user's role."""
    def _dep(user: User = Depends(require_user)) -> User:
        if user.role != role:
            raise HTTPException(status_code=403, detail=f"requires '{role}' role")
        return user
    return _dep


def may_edit_profile(user: User) -> bool:
    """L66 · the Company profile's edit right: every admin, and a member an admin granted it to
    (`users.profile_editor`, `POST /v1/auth/users/{id}/profile-editor`). A per-member right, not a third role:
    `require_role` is an exact match and every reader of `users.role` stays as it was (Step 0 item 3, M1)."""
    return user.role == "admin" or bool(user.profile_editor)


def require_profile_editor(user: User = Depends(require_user)) -> User:
    """L66 · a route that changes the Company profile. Everyone else in the workspace views it."""
    if not may_edit_profile(user):
        raise HTTPException(status_code=403, detail="requires the company profile edit right")
    return user


def resolve_org(
    request: Request,
    authorization: str = Header(default=""),
    db: Session = Depends(get_db),
) -> Organization:
    """Read-endpoint auth accepting EITHER the SDK Bearer key OR a human dashboard
    session. Lets the web app read its data over the login cookie (so the BFF
    never holds the API key) while the SDK keeps using its key. Both paths set the
    same RLS GUC. Ingest stays Bearer-only via require_org."""
    if authorization:
        # SDK path. NEVER card-gated: a missing card must not make a customer
        # silently lose audit evidence (P3 §4.3). Unchanged by #418: the key is
        # the credential here, whatever cookie rides along.
        #
        # NOR LOCKED, by the owner's rule as MAIN read it for pre-paddle P2
        # (rework 1, 2026-10-15): payment opens the dashboard and the RECORDING;
        # it does not open the customer's own evidence, which is theirs. So a
        # locked workspace's key still reads (`/v1/logs`, stats, analytics, the
        # export) and ingest still refuses: `require_org` is the only door to
        # `/v1/logs/batch`, and `capture_block` answers it 402 before any row is
        # written. Every read here is the workspace's own: `require_org` scopes
        # the transaction to this org (RLS, `_scope_org`), so a key can see no
        # other tenant's row. Pinned by test_pre_paddle_access.py
        # (`test_a_locked_workspaces_key_reads_its_own_evidence_and_records_nothing`).
        return require_org(request, authorization, db)
    # 🔴 #418 · the cookie path asks the SAME live-session question as
    # `require_user` — it used to read `user_id` and nothing else, for 21
    # endpoints including `/v1/logs/export` and the handoff mint.
    user = session_user(request, db)
    org = db.get(Organization, user.org_id)
    _ensure_session_org(org)   # L33 · #618 · the hold's reason, as `require_user` answers it (was session_gone)
    # Dashboard path — same gates as require_user, or the lock would be
    # trivially bypassed by every read endpoint that accepts a cookie.
    _enforce_dashboard_gates(request, org, user)
    if ip_refused(request, org):
        raise HTTPException(status_code=403, detail=IP_REFUSED_DETAIL)
    _scope_org(db, user.org_id)
    # A3 · who this request is, for a route that says so (the passport's
    # "issued to"): recorded ONLY here, on the validated cookie path. A Bearer
    # request returns above and never sets it.
    request.state.session_user = user
    return org


# ───────────────────────── platform-staff auth (site 3) ──────────────────────
# The admin site runs on its OWN mounted sub-app with its OWN SessionMiddleware
# (cookie `foxy_staff_session`, a distinct secret). The two apps are SIBLINGS, so
# their `request.session` objects never collide. require_staff reads ONLY the
# staff session key and never falls back to the customer session — so a customer
# cookie can never satisfy a staff route, and vice-versa.

# Ordered privilege ladder. A higher role satisfies any lower requirement.
_PLATFORM_ROLES = {"viewer": 0, "operator": 1, "superadmin": 2}


# Staff sessions expire after 2h regardless of the cookie (no remember-me · Phase E).
_STAFF_SESSION_MAX_AGE = timedelta(hours=2)


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def end_user_sessions(db: Session, user_id, keep_token: str | None = None) -> int:
    """#503 · revoke every live session of one customer account, except the one `keep_token` names: the session
    that changed the password keeps going, while a reset or a re-enable keeps none. `user_sessions` is under RLS,
    so the caller has scoped the transaction to the account's org. Does not commit; returns the count."""
    q = db.query(UserSession).filter(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
    if keep_token:
        q = q.filter(UserSession.token_hash != hash_session_token(keep_token))
    return q.update({UserSession.revoked_at: datetime.now(timezone.utc)}, synchronize_session=False)


def end_staff_sessions(db: Session, staff_user_id, keep_token: str | None = None) -> int:
    """#503 · the same for one staff account (`staff_sessions` has no RLS). Does not commit; returns the count."""
    q = db.query(StaffSession).filter(StaffSession.staff_user_id == staff_user_id,
                                      StaffSession.revoked_at.is_(None))
    if keep_token:
        q = q.filter(StaffSession.token_hash != hash_session_token(keep_token))
    return q.update({StaffSession.revoked_at: datetime.now(timezone.utc)}, synchronize_session=False)


def require_staff(request: Request, db: Session = Depends(get_db)) -> StaffUser:
    """Resolve the platform-staff user from the staff session cookie.

    CRUCIAL: does NOT call `_scope_org` — it leaves `app.current_org` unset so a
    staff query reads across ALL orgs (the docker `foxy` superuser bypasses FORCE
    RLS). A staff endpoint that wants to drill into one org's RLS-protected rows
    calls `set_org_scope_for_staff` deliberately."""
    staff_id = request.session.get("staff_user_id")
    if not staff_id:
        raise SessionGone("Not authenticated")
    try:
        sid = uuid.UUID(str(staff_id))
    except (ValueError, TypeError):
        # L27 rework 1 · a cookie forged with the secret, or left from another build: as `session_user` answers it, not
        # a 500 (the console's boot answers a 500 with Try again, which would loop)
        raise SessionGone("Not authenticated") from None
    staff = db.get(StaffUser, sid)
    if staff is None:
        raise SessionGone("Session user no longer exists")
    if staff.disabled:
        raise SessionGone("Account disabled")
    # Phase E: validate the DB session row so revoke / log-out-everywhere take effect and enforce
    # the 2h cap. 🔴 #418 · the token is REQUIRED: a staff cookie without one — pre-Phase-E, or
    # forged with STAFF_SESSION_SECRET — was a superadmin on `/admin/v1/auth/me` (MAIN, 6484b25).
    token = request.session.get("staff_session_token")
    if not token:
        raise SessionGone("Session expired or revoked")
    sess = db.execute(
        select(StaffSession).where(
            StaffSession.token_hash == hash_session_token(token),
            StaffSession.staff_user_id == staff.id,
            StaffSession.revoked_at.is_(None),
        )
    ).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if sess is None or (sess.created_at is not None
                        and now - sess.created_at > _STAFF_SESSION_MAX_AGE):
        raise SessionGone("Session expired or revoked")
    # Refresh last_seen_at, throttled to at most once a minute to avoid a write per request.
    if sess.last_seen_at is None or (now - sess.last_seen_at) > timedelta(seconds=60):
        sess.last_seen_at = now
        db.commit()
    return staff


def require_platform_role(min_role: str):
    """Dependency factory — gate a staff route on a MINIMUM platform role, using
    the viewer < operator < superadmin ladder (so superadmin passes everything)."""
    need = _PLATFORM_ROLES[min_role]

    def _dep(staff: StaffUser = Depends(require_staff)) -> StaffUser:
        have = _PLATFORM_ROLES.get(staff.platform_role, -1)
        if have < need:
            raise HTTPException(status_code=403, detail=f"requires '{min_role}' platform role")
        return staff

    return _dep


# ───────────────────────── step-up (re-auth) for danger actions ───────────────
# Every AUDITED danger mutation additionally requires a recent emailed code. Confirming
# one mints a short-lived grant in the staff session, so a burst of sensitive actions
# needs a single code (not one per click). The grant lives in the signed staff cookie.
STEP_UP_TTL = timedelta(minutes=10)
_STEP_UP_KEY = "step_up_until"


def grant_step_up(request: Request) -> None:
    """Mint a ~10-min step-up grant after an emailed code is confirmed."""
    request.session[_STEP_UP_KEY] = (datetime.now(timezone.utc) + STEP_UP_TTL).isoformat()


def step_up_active(request: Request) -> bool:
    raw = request.session.get(_STEP_UP_KEY)
    if not raw:
        return False
    try:
        exp = datetime.fromisoformat(raw)
    except (ValueError, TypeError):
        return False
    return exp >= datetime.now(timezone.utc)


def require_step_up_dep(request: Request, staff: StaffUser = Depends(require_staff)) -> StaffUser:
    """Route dependency for audited danger mutations — add via `dependencies=[Depends(...)]`.
    A missing/expired grant raises 403 `step_up_required`, which the SPA turns into an
    emailed-code prompt and then retries the request."""
    if not step_up_active(request):
        raise HTTPException(status_code=403, detail="step_up_required")
    return staff


def require_step_up_user(request: Request, user: User = Depends(require_user)) -> User:
    """Customer-side step-up gate (P15) — the SAME grant model as staff, but on the customer session.
    Add via `dependencies=[Depends(require_step_up_user)]` to audited danger mutations. A missing or
    expired grant raises 403 `step_up_required`, which the SPA turns into an emailed-code prompt and
    then retries the original request."""
    if not step_up_active(request):
        raise HTTPException(status_code=403, detail="step_up_required")
    return user


def set_org_scope_for_staff(db: Session, org_id) -> None:
    """Deliberately scope RLS to ONE org for a staff drill-down query (reuses the
    same RLS path as customers instead of ad-hoc SQL). Only call when a staff
    endpoint intends to read a single org's RLS-protected rows."""
    _scope_org(db, org_id)
