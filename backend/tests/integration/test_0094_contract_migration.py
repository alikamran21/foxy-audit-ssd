"""0094 · the contract half of #423 and #443, and #485 4b's index.

* #423 / #443 · the plaintext secret columns (`sso_connections.client_secret`, `webhook_subscriptions.secret`) and
  the plain sign-in columns (`login_events.ip`, `.user_agent`) are dropped. Every deployment has run the two
  commands that empty them (the owner's VM check, 2026-10-24: 0 plain rows on production and dev2), and the
  migration still refuses, naming the command, while any plain row remains: a missed deployment stops at migrate
  instead of losing a live credential.
* #580 · NOT here (L22 rework 1, MAIN's gate): a migration knows neither pepper, so it cannot tell a key row the
  current pepper finds from one under a retired pepper, which reaches its workspace only by `organizations.api_key_hash`.
  The column is cleared at request time instead (`test_580_request_time_clear.py`); 0094 leaves every value as it is.
* #485 4b · `ix_login_events_refused_fold`, the per-address fold's index, built CONCURRENTLY.

⚠ THIS FILE MOVES THE DATABASE IT RUNS AGAINST: it downgrades to 0093 and back, as
`test_concurrent_index_replay.py` does. Each test puts the tip back however it ended.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text

from app.db import engine

BACKEND = Path(__file__).resolve().parents[2]
HEAD = "0094"
_h = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731

PLAIN = {
    "sso": ("sso_connections", "client_secret", "app.encrypt_stored_secrets"),
    "webhook": ("webhook_subscriptions", "secret", "app.encrypt_stored_secrets"),
    "ip": ("login_events", "ip", "app.hash_login_events"),
    "user_agent": ("login_events", "user_agent", "app.hash_login_events"),
}


def _alembic(*args):
    env = dict(os.environ)
    env.setdefault("DATABASE_URL", "postgresql+psycopg://foxy:foxy@localhost:5433/foxy_pytest_exa")
    return subprocess.run([sys.executable, "-m", "alembic", *args], cwd=BACKEND, capture_output=True, text=True,
                          env=env)


def _version() -> str:
    with engine.connect() as conn:
        return conn.execute(text("SELECT version_num FROM alembic_version")).scalar()


def _columns(table: str) -> set[str]:
    with engine.connect() as conn:
        return {r[0] for r in conn.execute(text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = :t"), {"t": table})}


@pytest.fixture
def at_0093():
    """Down to 0093 for the test, and back to the tip afterwards with every plain value cleared first, so a refusal
    the test provoked can never leave the lane database stranded below the tip."""
    if _version() != HEAD:
        pytest.skip(f"lane database is at {_version()}; this file needs {HEAD}")
    down = _alembic("downgrade", "0093")
    assert down.returncode == 0, down.stderr[-1500:]
    yield
    if _version() != HEAD:
        with engine.begin() as conn:
            for table, column, _ in PLAIN.values():
                if column in _columns(table):
                    conn.execute(text(f"UPDATE {table} SET {column} = NULL"))
        up = _alembic("upgrade", "head")
        assert up.returncode == 0, up.stderr[-1500:]
    assert _version() == HEAD


def _plain_row(kind: str, org_id: str) -> None:
    with engine.begin() as conn:
        if kind == "sso":
            conn.execute(text("INSERT INTO sso_connections (id, org_id, email_domain, issuer, client_id, client_secret)"
                              " VALUES (:i, :o, :d, 'https://idp.example.test', 'cid', 'plain-secret')"),
                         {"i": uuid.uuid4(), "o": org_id, "d": f"{uuid.uuid4().hex[:8]}.example.test"})
        elif kind == "webhook":
            conn.execute(text("INSERT INTO webhook_subscriptions (id, org_id, url, secret) "
                              "VALUES (:i, :o, 'https://hooks.example.test/x', 'whsec_plain')"),
                         {"i": uuid.uuid4(), "o": org_id})
        else:
            conn.execute(text(f"INSERT INTO login_events (id, email, success, {kind}) "
                              "VALUES (:i, 'someone@example.test', false, 'plain')"), {"i": uuid.uuid4()})


@pytest.mark.parametrize("kind", sorted(PLAIN))
def test_a_plain_row_stops_the_upgrade_and_names_its_command(make_org, at_0093, kind):
    org = make_org()
    _plain_row(kind, org["org_id"])
    table, column, command = PLAIN[kind]
    up = _alembic("upgrade", "head")
    assert up.returncode != 0, "0094 dropped a column that still held a plain value"
    assert f"python -m {command}" in up.stderr, up.stderr[-1500:]
    assert _version() == "0093", "a refused 0094 left the database partly migrated"
    assert column in _columns(table), f"{table}.{column} was dropped although the upgrade refused"


def test_a_rerun_after_the_index_build_failed_finishes_the_upgrade(at_0093):
    """Code review of L22: the index build's autocommit block commits the drops first, so a build that fails (the
    deploy killed, a dropped connection, a deadlock on the busy `login_events`) leaves the columns gone and alembic at
    0093. `concurrent_index.py` says a re-run is the recovery; the re-run's plain-row check then read columns that no
    longer exist, and failed every time. Simulated: the four dropped by hand at 0093, as that failure leaves them."""
    with engine.begin() as conn:
        for table, column, _ in PLAIN.values():
            conn.execute(text(f"ALTER TABLE {table} DROP COLUMN {column}"))
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-1500:]
    assert _version() == HEAD
    with engine.connect() as conn:
        assert conn.execute(text("SELECT i.indisvalid FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid "
                                 "WHERE c.relname = 'ix_login_events_refused_fold'")).scalar() is True


def test_the_upgrade_drops_the_four_plain_columns_and_builds_the_fold_index(at_0093):
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-1500:]
    for table, column, _ in PLAIN.values():
        assert column not in _columns(table), f"{table}.{column} is still there"
    with engine.connect() as conn:
        row = conn.execute(text(
            "SELECT pg_get_indexdef(c.oid), i.indisvalid FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid "
            "WHERE c.relname = 'ix_login_events_refused_fold'")).one()
    definition, valid = row
    assert valid, "the fold index came back INVALID"
    assert "(org_id, ip_hash, created_at DESC)" in definition, definition
    assert "WHERE ((success IS FALSE) AND (last_attempt_at IS NOT NULL))" in definition, definition


def _signed_up() -> dict:
    """A workspace as `/v1/signup` and Google sign-up write it: the workspace, its legacy column (the pre-L17 writers
    put the primary's plain SHA-256 there) and its primary key row, in ONE transaction (`billing.signup` flushes,
    then commits once). `make_org` commits the workspace first, so it is not this shape."""
    from app.auth import current_pepper_id, hash_key
    from app.db import SessionLocal
    from app.models import ApiKey, Organization
    org_id, key = uuid.uuid4(), "foxy_sk_" + uuid.uuid4().hex + uuid.uuid4().hex[:16]
    db = SessionLocal()
    try:
        db.add(Organization(id=org_id, name="Signed Up", api_key_hash=_h(key), approval_status="approved"))
        db.flush()
        db.add(ApiKey(org_id=org_id, name="primary", key_hash=hash_key(key), key_prefix=key[:11] + "…" + key[-4:],
                      status="active", pepper_id=current_pepper_id()))
        db.commit()
    finally:
        db.close()
    return {"org_id": str(org_id), "api_key": key, "auth": {"Authorization": f"Bearer {key}"}}


def test_485_the_fold_query_can_use_the_index(at_0093):
    """The index serves `handoff_refusals.record`'s fold only if the planner may use it for that query: its
    predicate must follow from the query's WHERE. The query says `success IS false` (SQLAlchemy's `is_(False)`), and
    an index on `NOT success` is never chosen for it. On a table this small the planner prefers the single-column
    indexes whatever the predicate, so they are dropped for the EXPLAIN, inside a transaction rolled back."""
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import select

    from app.models import LoginEvent
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-1500:]
    query = (select(LoginEvent).where(
        LoginEvent.org_id == uuid.uuid4(), LoginEvent.success.is_(False), LoginEvent.last_attempt_at.is_not(None),
        LoginEvent.ip_hash == "x", LoginEvent.created_at >= datetime.now(timezone.utc) - timedelta(days=1))
        .order_by(LoginEvent.created_at.desc()).limit(1).with_for_update())
    with engine.connect() as conn:
        compiled = query.compile(dialect=conn.dialect)
        assert "login_events.success IS false" in str(compiled), "the fold query no longer says IS false"
        trans = conn.begin()
        try:
            conn.execute(text("DROP INDEX ix_login_events_org_id"))
            conn.execute(text("DROP INDEX ix_login_events_created_at"))
            conn.execute(text("SET LOCAL enable_seqscan = off"))
            plan = "\n".join(r[0] for r in conn.exec_driver_sql("EXPLAIN " + str(compiled), compiled.params))
        finally:
            trans.rollback()
    assert "ix_login_events_refused_fold" in plan, plan


def _column_of(org_id: str) -> str:
    with engine.connect() as conn:
        return conn.execute(text("SELECT api_key_hash FROM organizations WHERE id = :o"), {"o": org_id}).scalar()


def test_580_a_primary_under_a_retired_pepper_still_authenticates_after_the_upgrade(client, at_0093):
    """MAIN's gate of L22: 0094 cleared the column of every workspace with a same-transaction key row, and a row
    under a RETIRED pepper reaches its workspace only by that column (`auth._key_owner`, the #500 paragraph). The
    row here is under a pepper this deployment no longer holds; after `upgrade head` the key still authenticates."""
    import hmac
    org = _signed_up()
    with engine.begin() as conn:
        conn.execute(text("UPDATE api_keys SET key_hash = :k, pepper_id = 'retired000000000' WHERE org_id = :o"),
                     {"k": hmac.new(b"a-retired-pepper", org["api_key"].encode(), hashlib.sha256).hexdigest(),
                      "o": org["org_id"]})
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-1500:]
    assert _column_of(org["org_id"]) == _h(org["api_key"]), "the migration changed the legacy column"
    assert client.get("/v1/verify", headers=org["auth"]).status_code == 200, "the customer is locked out"


def test_a_row_holding_both_forms_is_counted_apart_with_its_own_way_out(make_org, at_0093):
    """MAIN's gate of L22: `encrypt_stored_secrets` skips a row that holds both the plain secret and its ciphertext
    ("not ours to guess"), so telling the operator to run it for that row loops forever. Such rows are counted apart,
    with what to do instead; a plain-only row still names the command."""
    org = make_org()
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO sso_connections (id, org_id, email_domain, issuer, client_id, client_secret, "
                          "client_secret_key_enc) VALUES (:i, :o, :d, 'https://idp.example.test', 'cid', "
                          "'plain-secret', 'a-ciphertext-stand-in')"),
                     {"i": uuid.uuid4(), "o": org["org_id"], "d": f"{uuid.uuid4().hex[:8]}.example.test"})
        conn.execute(text("INSERT INTO webhook_subscriptions (id, org_id, url, secret) "
                          "VALUES (:i, :o, 'https://hooks.example.test/x', 'whsec_plain')"),
                     {"i": uuid.uuid4(), "o": org["org_id"]})
    up = _alembic("upgrade", "head")
    assert up.returncode != 0
    err = " ".join(up.stderr.split())
    assert "1 sso_connections row(s) hold both a plain client_secret and its client_secret_key_enc" in err, err[-1500:]
    assert "1 webhook_subscriptions row(s) with a plain secret (run `python -m app.encrypt_stored_secrets`)" in err
    assert "skips" in err and "NULL" in err, "the message does not say what to do with a row the command skips"
    # Code review of the rework: the tables are under FORCE RLS, so the hand UPDATE as a confined role matches 0 rows.
    assert "row_security = off" in err and "WHERE client_secret IS NOT NULL AND client_secret_key_enc IS NOT NULL " \
        "AND client_secret_key_enc <> ''" in err, err[-1500:]


def test_the_downgrade_puts_the_columns_back_empty_and_drops_the_index(at_0093):
    """0093 is where the fixture leaves it; up and down again is the replay."""
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-1500:]
    down = _alembic("downgrade", "0093")
    assert down.returncode == 0, down.stderr[-1500:]
    for table, column, _ in PLAIN.values():
        assert column in _columns(table), f"{table}.{column} did not come back"
    with engine.connect() as conn:
        assert conn.execute(text("SELECT 1 FROM pg_class WHERE relname = 'ix_login_events_refused_fold'")).first() \
            is None


# -- L28 · #613 · the refusal's edges: an empty ciphertext is no ciphertext, and one snapshot -------------------------

def _sso_row(org_id: str, enc: str) -> None:
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO sso_connections (id, org_id, email_domain, issuer, client_id, client_secret, "
                          "client_secret_key_enc) VALUES (:i, :o, :d, 'https://idp.example.test', 'cid', "
                          "'plain-secret', :e)"),
                     {"i": uuid.uuid4(), "o": org_id, "d": f"{uuid.uuid4().hex[:8]}.example.test", "e": enc})


def test_an_empty_ciphertext_is_counted_as_a_plain_row_not_both(make_org, at_0093):
    """`encrypt_stored_secrets` encrypted any row whose ciphertext was falsy, `''` included, but 0094 counted
    `cipher IS NOT NULL`, so a `''` row was "both forms" and the message told the operator to NULL its plain value
    by hand: the only copy. It is a plain row now, sent to its command."""
    org = make_org()
    _sso_row(org["org_id"], "")
    up = _alembic("upgrade", "head")
    assert up.returncode != 0
    assert "1 sso_connections row(s) with a plain client_secret" in up.stderr, up.stderr[-1500:]
    assert "hold both" not in up.stderr, up.stderr[-1500:]


def test_a_real_ciphertext_is_still_both(make_org, at_0093):
    org = make_org()
    _sso_row(org["org_id"], "gAAAAA-a-ciphertext")
    up = _alembic("upgrade", "head")
    assert up.returncode != 0
    assert "1 sso_connections row(s) hold both" in up.stderr, up.stderr[-1500:]


def test_the_quoted_cleanup_run_as_written_leaves_an_empty_ciphertext_rows_only_copy(make_org, at_0093):
    """L28 rework 1 (MAIN's gate): the count already treats `''` as no ciphertext, but the hand `UPDATE` the message
    quotes still said `cipher IS NOT NULL`, so an operator clearing the "both" rows also NULLed a `''` row's plain
    value: its only copy. Run as written, the quoted statement clears only the row whose ciphertext is real."""
    empty, real = make_org(), make_org()            # one SSO connection per workspace
    _sso_row(empty["org_id"], "")
    _sso_row(real["org_id"], "gAAAAA-a-ciphertext")
    up = _alembic("upgrade", "head")
    assert up.returncode != 0
    quoted = re.findall(r"`(UPDATE sso_connections [^`]+)`", " ".join(up.stderr.split()))
    assert len(quoted) == 1, up.stderr[-1500:]
    with engine.begin() as conn:
        conn.execute(text("SET LOCAL row_security = off"))
        conn.execute(text(quoted[0]))
        rows = dict(conn.execute(text("SELECT client_secret_key_enc, client_secret FROM sso_connections "
                                      "WHERE org_id IN (:e, :r)"), {"e": empty["org_id"], "r": real["org_id"]}).all())
    assert rows == {"": "plain-secret", "gAAAAA-a-ciphertext": None}, rows
