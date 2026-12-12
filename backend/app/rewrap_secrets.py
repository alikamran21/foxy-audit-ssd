"""Move every stored secret under the first key of PROVIDER_KEY_ENCRYPTION_KEY (L48, the KEK rotation).

    python -m app.rewrap_secrets --status   # no database: how many keys this process holds, and their ids
    python -m app.rewrap_secrets --check    # changes nothing; exit 0 only when every row is under the first key
    python -m app.rewrap_secrets            # re-encrypt, under the first key, every row a later key opens

Run inside the foxy-backend container, which holds the KEK and the application. The procedure that uses it,
step by step, is `deploy/SECRET_ROTATION_RUNBOOK.md`; `deploy/kek_rotate.sh` drives it on the VM.

The KEK wraps five columns, listed once in `COLUMNS`, each with the binding its writer uses: the three BYOK
provider keys of `org_policies` (`gemini`, `openai`, `qwen`), the SSO client secret (`sso`) and each webhook's
signing key (`webhook:<subscription id>`). `backend/tests/test_rewrap_keys.py` fails if a `*_enc` column in the
models is missing from the list, so a new one cannot be skipped silently.

Every row holding a ciphertext is one of:
  * `primary`: opens with the first key alone, and its envelope names this row's workspace and binding;
  * `older`: opens, with the right context, only with a later key;
  * `unreadable`: no configured key opens it;
  * `mismatch`: it opens, but the envelope names another workspace or binding, or is malformed.

The rewrap needs at least two usable keys. For each `older` row it re-encrypts with the first key, checks the new
token opens with the first key alone to the same value, and writes it with a compare-and-set (`WHERE <column> =
<the token it read>`): a row saved in between, which the backend already encrypts with the first key, is counted
as `changed` and left alone. Not `FOR UPDATE`, which deadlocks with the admin chain's locks. Each workspace is
scoped with `_scope_org` in its own session (the confined role, the tables' FORCE RLS) and committed on its own,
so a run is resumable and a second run finds nothing to do. `unreadable` and `mismatch` rows are never written,
are listed, and make the run exit 1; the other rows still move. A database error in one workspace (a deadlock, a
dropped connection) rolls that workspace back, names it and the exception's class only (SQLAlchemy's message
carries the statement's parameters, which are ciphertexts), and the run goes on to the next and exits 1. A column
the model stamps on every update (`org_policies.updated_at`) is left as it was: a rotation is not an edit.

It prints counts, row ids and workspace ids only: never a key, a plaintext, a ciphertext or an email domain.

L54 · Live proof's `keys` check counts one workspace the same way, through `scan_workspace` (the per-workspace body of
`_scan`), so every ciphertext still goes only from this module to `crypto_secrets`.
"""

from __future__ import annotations

import argparse
import sys
from typing import Callable, NamedTuple

from .crypto_secrets import (ENCRYPTION_KEY_ENV, SecretDecryptionError, decrypt_secret, encryption_status,
                             key_ids, rewrap_secret, under_primary)
from .models import OrgPolicy, SsoConnection, WebhookSubscription
from .routers.sso import SSO_SECRET_LABEL
from .webhook_delivery import webhook_label

PRIMARY, OLDER, UNREADABLE, MISMATCH = "primary", "older", "unreadable", "mismatch"
KINDS = (PRIMARY, OLDER, UNREADABLE, MISMATCH)


class Column(NamedTuple):
    """One KEK-wrapped column: its table, the row's id and workspace columns, the ciphertext, the binding."""
    table: str
    row_id: object
    org_id: object
    enc: object
    label: Callable[[object], str]

    @property
    def name(self) -> str:
        return f"{self.table}.{self.enc.key}"


#: The five columns under the KEK, each with the label its writer binds (`routers/policies.py` `_store_key`,
#: `routers/sso.py`, `routers/webhooks.py`) and its reader checks (`judge_routing._decrypt_optional`,
#: `routers.sso.sso_client_secret`, `webhook_delivery.webhook_signing_key`). Read only by this command, which
#: hands each ciphertext to `crypto_secrets` and nothing else (`test_stored_secret_guards.py` names it).
COLUMNS = (
    Column("org_policies", OrgPolicy.org_id, OrgPolicy.org_id, OrgPolicy.gemini_key_enc, lambda _id: "gemini"),
    Column("org_policies", OrgPolicy.org_id, OrgPolicy.org_id, OrgPolicy.openai_key_enc, lambda _id: "openai"),
    Column("org_policies", OrgPolicy.org_id, OrgPolicy.org_id, OrgPolicy.qwen_key_enc, lambda _id: "qwen"),
    Column("sso_connections", SsoConnection.id, SsoConnection.org_id, SsoConnection.client_secret_key_enc,
           lambda _id: SSO_SECRET_LABEL),
    Column("webhook_subscriptions", WebhookSubscription.id, WebhookSubscription.org_id,
           WebhookSubscription.signing_key_enc, webhook_label),
)


def classify(token: str, org_id, label: str) -> str:
    """`primary`, `older`, `unreadable` or `mismatch` for one stored token. The value is dropped at once."""
    from cryptography.fernet import InvalidToken
    try:
        decrypt_secret(token, org_id, label)
    except SecretDecryptionError as exc:
        return UNREADABLE if isinstance(exc.__cause__, InvalidToken) else MISMATCH
    return PRIMARY if under_primary(token) else OLDER


def _org_ids() -> list:
    from sqlalchemy import select

    from .db import SessionLocal
    from .models import Organization
    db = SessionLocal()
    try:                                       # organizations carries no RLS
        return list(db.execute(select(Organization.id).order_by(Organization.id)).scalars())
    finally:
        db.close()


def _rows(db, column: Column, org_id):
    """(row id, token) for every row of this workspace with a non-empty ciphertext in `column`."""
    from sqlalchemy import select
    stmt = (select(column.row_id, column.enc)
            .where(column.org_id == org_id, column.enc.is_not(None))
            .order_by(column.row_id))
    return [(row_id, token) for row_id, token in db.execute(stmt).all() if str(token).strip()]


def _compare_and_set(db, column: Column, row_id, old: str, new: str) -> bool:
    """Write `new` only if the row still holds `old`. False when a save got there first. Every column the model
    stamps on update (`onupdate`, as `org_policies.updated_at`) is set to itself, so the rotation leaves it alone."""
    from sqlalchemy import update
    model = column.enc.class_
    pinned = {c.key: c for c in model.__table__.columns if c.onupdate is not None}
    result = db.execute(update(model)
                        .where(column.row_id == row_id, column.enc == old)
                        .values({**pinned, column.enc.key: new}))
    return result.rowcount == 1


def scan_workspace(db, org_id, *, rewrap: bool = False) -> tuple[dict, list[str]]:
    """One workspace, in the caller's transaction (scoped by the caller): ({column name: {kind or outcome: count}},
    the lines naming each row not under the first key). With `rewrap`, each `older` row is re-encrypted under the
    first key with a compare-and-set; nothing is committed here. Reads each ciphertext and hands it only to
    `crypto_secrets`; returns counts and row ids, never a value."""
    outcomes = ("rewrapped", "changed", "failed") if rewrap else ()
    local = {c.name: dict.fromkeys(KINDS + outcomes, 0) for c in COLUMNS}
    lines: list[str] = []
    for column in COLUMNS:
        tally = local[column.name]
        for row_id, token in _rows(db, column, org_id):
            label = column.label(row_id)
            kind = classify(token, org_id, label)
            tally[kind] += 1
            where = f"{column.name} {row_id} (workspace {org_id})"
            if kind == PRIMARY:
                continue
            if kind != OLDER or not rewrap:
                lines.append(f"  {kind}: {where}")
                continue
            try:
                new = rewrap_secret(token, org_id, label)
            except SecretDecryptionError:
                tally["failed"] += 1
                lines.append(f"  did not re-encrypt, left as it was: {where}")
                continue
            if _compare_and_set(db, column, row_id, token, new):
                tally["rewrapped"] += 1
            else:
                tally["changed"] += 1
                lines.append(f"  saved meanwhile, left as saved: {where}")
    return local, lines


def stored_counts(db, org_id) -> dict[str, int]:
    """{column name: how many non-empty ciphertexts this workspace stores}, without opening any: what the `keys`
    check reports when the process holds no usable key."""
    return {column.name: len(_rows(db, column, org_id)) for column in COLUMNS}


def _scan(rewrap: bool) -> tuple[dict, list[str], int, int]:
    """Walk every workspace. Returns ({column name: {kind or outcome: count}}, the lines naming each row that is
    not under the first key, the number of workspaces, the number that failed with a database error). A failed
    workspace is rolled back and counts nothing."""
    from sqlalchemy.exc import SQLAlchemyError

    from .auth import _scope_org
    from .db import SessionLocal
    outcomes = ("rewrapped", "changed", "failed") if rewrap else ()
    counts = {c.name: dict.fromkeys(KINDS + outcomes, 0) for c in COLUMNS}
    named: list[str] = []
    failed_orgs = 0
    orgs = _org_ids()
    for org_id in orgs:
        db = SessionLocal()
        try:
            _scope_org(db, org_id)
            local, lines = scan_workspace(db, org_id, rewrap=rewrap)
            if rewrap:
                db.commit()
        except SQLAlchemyError as exc:
            db.rollback()
            failed_orgs += 1
            # The class name only: str(exc) carries the statement's parameters, which are ciphertexts.
            named.append(f"  workspace {org_id} failed and was rolled back: {type(exc).__name__}; run again")
            continue
        finally:
            if not rewrap:
                db.rollback()
            db.close()
        for name, tally in local.items():
            for k, v in tally.items():
                counts[name][k] += v
        named.extend(lines)
    return counts, named, len(orgs), failed_orgs


def _print_counts(counts: dict, columns: tuple[str, ...]) -> None:
    for name, tally in counts.items():
        print(f"  {name:<38}" + "".join(f" {k} {tally[k]:>5}" for k in columns))


def status() -> int:
    """No database. The keys this process holds, by id, the first marked as the one that encrypts."""
    state = encryption_status()
    ids = key_ids()
    word = {"ok": "usable", "malformed": "malformed (not urlsafe-base64 32-byte Fernet keys)",
            "unset": "not set"}[state]
    print(f"{ENCRYPTION_KEY_ENV}: {len(ids)} key(s), {word}")
    for n, key_id in enumerate(ids, 1):
        print(f"key {n}: {key_id}" + (" encrypts" if n == 1 else ""))
    return 0 if state == "ok" else 2


def check() -> int:
    """Changes nothing. 0 only when every stored ciphertext is under the first key."""
    counts, named, orgs, failed = _scan(rewrap=False)
    print(f"rewrap_secrets --check: {orgs} workspace(s) scanned, {len(key_ids())} key(s)")
    _print_counts(counts, KINDS)
    for line in named:
        print(line)
    remaining = sum(t[k] for t in counts.values() for k in (OLDER, UNREADABLE, MISMATCH))
    print(f"{remaining} row(s) not under the first key")
    if failed:
        print(f"{failed} workspace(s) could not be read: not proven")
    return 1 if remaining or failed else 0


def rewrap_all() -> int:
    counts, named, orgs, failed = _scan(rewrap=True)
    print(f"rewrap_secrets: {orgs} workspace(s) scanned, {len(key_ids())} key(s)")
    _print_counts(counts, (PRIMARY, OLDER, "rewrapped", "changed", "failed", UNREADABLE, MISMATCH))
    for line in named:
        print(line)
    left = sum(t[k] for t in counts.values() for k in ("failed", UNREADABLE, MISMATCH))
    if failed:
        print(f"{failed} workspace(s) failed and were rolled back; run again")
    elif left:
        print(f"{left} row(s) left alone that no rewrap can move")
    else:
        print("every row is under the first key")
    return 1 if left or failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.rewrap_secrets", description=__doc__.split("\n\n")[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--status", action="store_true", help="no database: the keys this process holds, by id")
    mode.add_argument("--check", action="store_true",
                      help="change nothing; exit 0 only when every row is under the first key, else 1")
    args = parser.parse_args(argv)
    if args.status:
        return status()
    if encryption_status() != "ok":
        print(f"refusing to run: {ENCRYPTION_KEY_ENV} is not set or not a usable key list, so no stored secret "
              "can be read. Set it in the backend's environment first.")
        return 2
    if args.check:
        return check()
    if len(key_ids()) < 2:
        print(f"refusing to run: {ENCRYPTION_KEY_ENV} holds one key, so there is nothing to rotate to. "
              "Put the new key first and keep the old one second (deploy/kek_rotate.sh stage).")
        return 2
    return rewrap_all()


if __name__ == "__main__":
    sys.exit(main())
