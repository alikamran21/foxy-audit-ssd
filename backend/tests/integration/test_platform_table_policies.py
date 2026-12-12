"""#134 · the four platform tables under FORCE RLS have a policy, so a confined
role reads them instead of reading nothing.

Seventeen tables carry ENABLE + FORCE; thirteen have the tenant policy and four
had NONE -- staff_sessions, staff_notifications, platform_config,
platform_announcements -- which under FORCE is deny-all to any role that is not
superuser or BYPASSRLS. Nothing noticed because every staff path runs as the
superuser. Migration 0075 gives each a platform-wide policy.

Measured, not reasoned: the census reads pg_class/pg_policies, and the read
under `SET LOCAL ROLE foxy_app` is the read `require_staff` would make on a
confined console -- against a session row that a real staff login just minted,
so "zero rows" and "cannot see rows" cannot be confused.
"""

from __future__ import annotations

import pytest
from sqlalchemy import text

from app.db import SessionLocal

CONFINED = 'SET LOCAL ROLE "foxy_app"'
#: #468 item 2 · `staff_verification_codes` since 0088, on 0075's pattern.
PLATFORM_TABLES = ("staff_sessions", "staff_notifications",
                   "platform_config", "platform_announcements", "staff_verification_codes")


@pytest.fixture
def confined():
    db = SessionLocal()
    try:
        db.execute(text(CONFINED))
        yield db
    finally:
        db.rollback()
        db.close()


def test_no_table_under_force_rls_is_left_without_a_policy() -> None:
    """The census, against the catalog. FORCE with zero policies is deny-all by
    construction; a table in that state is an accident of an ENABLE/FORCE pair
    that was never followed by CREATE POLICY, and it shows up here by name."""
    db = SessionLocal()
    try:
        rows = db.execute(text("""
            SELECT c.relname,
                   (SELECT count(*) FROM pg_policies p WHERE p.tablename = c.relname)
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
              AND c.relforcerowsecurity
            ORDER BY 1
        """)).all()
    finally:
        db.close()
    forced = {name: n for name, n in rows}
    assert len(forced) >= 17, f"the census found only {sorted(forced)}"
    for table in PLATFORM_TABLES:
        assert table in forced, f"{table} is no longer under FORCE RLS -- re-read 0075"
    without = sorted(name for name, n in forced.items() if n == 0)
    assert not without, (
        "FORCE ROW LEVEL SECURITY and no policy -- deny-all to any confined role: "
        f"{without}")


def test_a_confined_role_can_read_the_staff_session_it_would_authenticate_with(
        make_staff, staff_login, confined) -> None:
    """The read `require_staff` makes, as the role a confined console would run
    as. A real login mints the row first, so the assertion is on a row that is
    known to exist -- 0 here means blinded, not empty."""
    staff = make_staff()
    staff_login(staff["email"], staff["password"])
    seen = confined.execute(text(
        "SELECT count(*) FROM staff_sessions WHERE staff_user_id = :sid"
    ), {"sid": staff["id"]}).scalar_one()
    assert seen >= 1, "the confined role cannot see the staff session that was just minted"
    assert confined.execute(text("SELECT current_user")).scalar_one() == "foxy_app"


@pytest.mark.parametrize("table", PLATFORM_TABLES)
def test_a_confined_role_can_read_every_platform_table(confined, table) -> None:
    """Every one of the four, not only the one the console dies on first: a
    SELECT that returns rather than raising or silently yielding nothing. The
    count is not asserted -- three of these are legitimately empty on a fresh
    database -- but `row_security_active` is, so the policy is what admits the
    read, not a lapse in FORCE."""
    assert confined.execute(text(f"SELECT row_security_active('{table}')")).scalar_one() is True
    confined.execute(text(f"SELECT count(*) FROM {table}")).scalar_one()
    if table == "platform_config":
        # one row written as foxy_app, so the WITH CHECK half is exercised too
        confined.execute(text(
            "INSERT INTO platform_config (key, value, updated_at) "
            "VALUES ('probe.0075', '1'::jsonb, now()) "
            "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"))
        assert confined.execute(text(
            "SELECT value::text FROM platform_config WHERE key = 'probe.0075'")).scalar_one() == "1"
