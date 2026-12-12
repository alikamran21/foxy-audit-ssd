"""#371 · no integration test sets the session timezone without LOCAL.

A plain `SET TimeZone` inside a transaction that COMMITS stays on the pooled
connection, and every later test that draws that connection runs in the zone
the earlier test chose -- the order dependency behind #323. Measured: after one
`SET TIME ZONE 'Pacific/Kiritimati'` + commit on a closed session, three fresh
sessions all reported Pacific/Kiritimati. (A SET that is rolled back is
reverted by Postgres, which is why only the committing path leaked.)

Two guards: the pool does not carry a zone across sessions right now, and the
suite's source contains no non-LOCAL SET of the zone -- the second so a third
one cannot land quietly.
"""

from __future__ import annotations

import re
from pathlib import Path

from sqlalchemy import text

from app.db import SessionLocal

_HERE = Path(__file__).resolve().parent
# "SET" then spaces, then the zone setting in any of its spellings, with no
# LOCAL in between. Character classes rather than escapes on purpose: this
# repo's shell collapses backslashes in heredocs (the protocol's tooling note),
# and a regex that lost an escape silently matches nothing.
_SET_ZONE = re.compile(r"SET[ ]+(?!LOCAL)(TIME[ ]+ZONE|TimeZone|timezone)", re.I)


def test_no_integration_test_sets_the_zone_without_local() -> None:
    offenders = []
    for path in sorted(_HERE.glob("test_*.py")):
        if path.name == Path(__file__).name:
            continue                      # the self-test below holds the shapes as literals
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("#", 1)[0]
            # only statements that are EXECUTED - prose (this docstring included)
            # may name the shape; a db.execute(...) / conn.execute(...) may not
            if "execute(" in code and _SET_ZONE.search(code) and "LOCAL" not in code:
                offenders.append(f"{path.name}:{lineno}: {line.strip()}")
    assert not offenders, (
        "a non-LOCAL SET of the session zone leaks onto the pool once anything "
        "commits after it (#371): " + " | ".join(offenders))


def test_the_scan_would_catch_the_two_lines_it_was_written_for() -> None:
    """A scan that matches nothing is a scan, not a guard: the two shapes the
    register names must match, and their LOCAL forms must not."""
    assert _SET_ZONE.search("db.execute(text(f\"SET TIME ZONE '{zone}'\"))")
    assert _SET_ZONE.search("db.execute(text(\"SET TimeZone = '%s'\" % tz))")
    assert not _SET_ZONE.search("db.execute(text(f\"SET LOCAL TIME ZONE '{zone}'\"))")
    assert not _SET_ZONE.search("db.execute(text(\"SET LOCAL TimeZone = '%s'\" % tz))")


def test_a_fresh_session_runs_in_the_servers_zone() -> None:
    """The live half: whatever ran before this test, a new session must report
    the server's configured zone, not one a test left behind. Read from the
    server's own reset value rather than restated, so this holds on a UTC
    cluster and on this UTC+5 machine alike."""
    db = SessionLocal()
    try:
        reset_val = db.execute(text(
            "SELECT reset_val FROM pg_settings WHERE name = 'TimeZone'")).scalar_one()
        current = db.execute(text("SHOW TimeZone")).scalar_one()
    finally:
        db.close()
    assert current == reset_val, (
        f"a fresh session reports {current!r} but the server's reset value is "
        f"{reset_val!r}: a test leaked its zone onto the pool")
