"""#407 · the concurrent index migrations replay, and heal an interrupted build.

`tests/test_concurrent_index_migrations.py` asserts the DDL these revisions
send. A mock cannot say whether Postgres ACCEPTED it, and the two constraints
`CONCURRENTLY` brings are both database facts:

  * it is rejected outright inside a transaction, which is the whole reason
    `migrations/concurrent_index.py` opens an `autocommit_block()`;
  * an interrupted build leaves an index with `pg_index.indisvalid = false` —
    never used by the planner, never cleaned up on its own — and a re-run of
    `CREATE INDEX CONCURRENTLY IF NOT EXISTS` sees the NAME, skips, and reports
    success over an index nothing can use. That silent outcome is what the
    helper's invalid-index check exists to prevent, and it is only observable
    against a real catalogue.

⚠ THIS FILE MOVES THE DATABASE IT RUNS AGAINST. It downgrades to 0078 and back
up, so it runs alone on the lane database rather than beside the rest of the
suite. Each test restores the tip before it returns, and the fixture asserts it.

    DATABASE_URL=postgresql+psycopg://foxy:foxy@localhost:5433/foxy_pytest_exa \\
        python -m pytest tests/integration/test_concurrent_index_replay.py -q
"""
from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import text

from app.db import SessionLocal

BACKEND = Path(__file__).resolve().parents[2]

#: The four partial indexes 0079, 0080 and 0081 build, and the tables they sit
#: on. Written out rather than derived, deliberately: a guard that read the
#: names out of the same migrations it is checking would follow a rename
#: instead of catching one, and the point here is that these four exist.
INDEXES = {
    "ix_notifications_email_pending": "notifications",
    "ix_notifications_email_pending_user": "notifications",
    "ix_notifications_email_undelivered": "notifications",
    "ix_staff_notifications_email_undelivered": "staff_notifications",
}


def _head() -> str:
    """The tip, DERIVED from the revision files and never written here. This file
    pinned "0081", so the day 0082 landed its fixture would have skipped every
    test in it for good — a skip `test_skip_inventory` says cannot fire at the
    start of a run. Read with `ast`, not imported: a revision id is a module-level
    assignment, and importing would drag alembic's `op` into the collection."""
    revisions, parents = set(), set()
    for path in (BACKEND / "migrations" / "versions").glob("*.py"):
        found = {}
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in ("revision",
                                                                      "down_revision"):
                        found[target.id] = node.value.value
        revisions.add(found["revision"])
        if found.get("down_revision"):
            parents.add(found["down_revision"])
    (head,) = revisions - parents
    return head


def _alembic(*args):
    env = dict(os.environ)
    env.setdefault("DATABASE_URL",
                   "postgresql+psycopg://foxy:foxy@localhost:5433/foxy_pytest_exa")
    return subprocess.run([sys.executable, "-m", "alembic", *args],
                          cwd=BACKEND, capture_output=True, text=True, env=env)


def _snapshot():
    db = SessionLocal()
    try:
        rows = db.execute(text(
            "SELECT c.relname, pg_get_indexdef(c.oid), i.indisvalid "
            "FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid "
            "WHERE c.relname = ANY(:names)"), {"names": list(INDEXES)}).all()
        version = db.execute(text("SELECT version_num FROM alembic_version")).scalar()
    finally:
        db.close()
    return version, {r[0]: (r[1], r[2]) for r in rows}


@pytest.fixture
def at_the_tip():
    """Refuse to run unless the lane database starts at the tip, and put it back
    there afterwards however the test ended. A half-migrated lane database is
    the failure that looks like a regression in every OTHER file."""
    version, indexes = _snapshot()
    if version != _head() or len(indexes) != len(INDEXES):
        pytest.skip(f"lane database is at {version} with {len(indexes)} of "
                    f"{len(INDEXES)} indexes; this file needs the tip")
    yield indexes
    if _snapshot()[0] != _head():
        _alembic("upgrade", "head")


def test_the_three_revisions_replay_down_and_up(at_the_tip):
    """The plain question: do they still work? `CREATE INDEX CONCURRENTLY`
    inside alembic's transaction is an error, not a warning, so a replay that
    completes is also the proof that the autocommit block is doing its job."""
    before = at_the_tip

    down = _alembic("downgrade", "0078")
    assert down.returncode == 0, down.stderr[-800:]
    version, gone = _snapshot()
    assert version == "0078"
    assert gone == {}, f"the downgrade left indexes behind: {sorted(gone)}"

    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-800:]
    version, after = _snapshot()
    assert version == _head()
    assert set(after) == set(INDEXES), sorted(after)
    for name in INDEXES:
        assert after[name][1] is True, f"{name} came back INVALID"
        assert after[name][0] == before[name][0], (
            f"{name} was rebuilt with a different definition:\n"
            f"  before {before[name][0]}\n  after  {after[name][0]}")


def _upgrade_statements(prefix: str) -> list[str]:
    """The CREATE statements `<prefix>.upgrade()` issues, with `op` recorded.

    The same technique as `tests/test_concurrent_index_migrations.py`, kept
    local on purpose: that file is the hermetic suite and importing across the
    two would make the Postgres tier depend on it collecting.
    """
    import contextlib
    import importlib.util

    sys.path.insert(0, str(BACKEND))
    try:
        from migrations import concurrent_index

        path = next((BACKEND / "migrations" / "versions").glob(f"{prefix}_*.py"))
        spec = importlib.util.spec_from_file_location(f"_replay_{prefix}", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        captured: list[str] = []

        class _Recorder:
            def get_bind(self):
                return self

            def get_context(self):
                return self

            def exec_driver_sql(self, sql):
                captured.append(" ".join(str(sql).split()))

            def execute(self, *_a, **_kw):
                return self

            def scalar(self):
                return None

            @contextlib.contextmanager
            def autocommit_block(self):
                yield

        original = concurrent_index.op
        concurrent_index.op = _Recorder()
        try:
            module.upgrade()
        finally:
            concurrent_index.op = original
    finally:
        sys.path.remove(str(BACKEND))
    return [s for s in captured if s.startswith("CREATE INDEX")]


def test_a_concurrent_build_and_a_blocking_one_produce_the_same_index(at_the_tip):
    """⚠ THE FACT THE WHOLE SHAPE RESTS ON. These three revisions were EDITED
    after they shipped, which is only defensible because `CONCURRENTLY` changes
    HOW an index is built and never WHAT exists afterwards. If that stopped
    being true, a database that ran the old file and one that ran the new file
    would hold different schemas, and editing rather than adding a revision
    would have been the wrong call.

    Both forms are built from ONE source statement — the migration's own. An
    earlier draft of this test fed `pg_get_indexdef`'s OUTPUT back in as the
    source for the second build and failed: re-parsing a rendered predicate
    moves the casts (`(ARRAY[...])::text[]` becomes `ARRAY[(...)::text]`). That
    is a round-trip difference and says nothing about CONCURRENTLY, which is
    exactly the confusion this note exists to stop the next reader repeating.
    """
    db = SessionLocal()
    try:
        for prefix in ("0079", "0080", "0081"):
            for statement in _upgrade_statements(prefix):
                name = statement.split('"')[1]
                conc = statement.replace(f'"{name}"', '"_probe_conc"', 1)
                plain = (conc.replace("CONCURRENTLY ", "", 1)
                             .replace("IF NOT EXISTS ", "", 1)
                             .replace('"_probe_conc"', '"_probe_plain"', 1))
                rendered = {}
                for probe, ddl in (("_probe_conc", conc), ("_probe_plain", plain)):
                    db.execute(text(f'DROP INDEX IF EXISTS "{probe}"'))
                    db.commit()
                    if "CONCURRENTLY" in ddl:
                        # the same constraint the migration has: not in a
                        # transaction. The ORM session is committed above, so
                        # this runs on its own autocommitting connection.
                        with db.get_bind().connect().execution_options(
                                isolation_level="AUTOCOMMIT") as raw:
                            raw.exec_driver_sql(ddl)
                    else:
                        db.execute(text(ddl))
                        db.commit()
                    rendered[probe] = db.execute(text(
                        "SELECT pg_get_indexdef(c.oid) FROM pg_class c "
                        "WHERE c.relname = :n"), {"n": probe}).scalar()
                    db.execute(text(f'DROP INDEX IF EXISTS "{probe}"'))
                    db.commit()
                a = rendered["_probe_conc"].replace("_probe_conc", "X")
                b = rendered["_probe_plain"].replace("_probe_plain", "X")
                assert a == b, (
                    f"{prefix} / {name}: CONCURRENTLY now produces a different "
                    f"index from the blocking form.\n  concurrent {a}\n  plain "
                    f"     {b}")
    finally:
        db.close()


def test_an_interrupted_build_is_healed_by_re_running_the_upgrade(at_the_tip):
    """The recovery, reproduced the way it actually happens: the upgrade dies
    mid-build, so alembic's version row is still on the PREVIOUS revision and
    Postgres holds an invalid index. The operator re-runs `alembic upgrade`.

    Without the helper's check the re-run reports success and leaves the index
    invalid — measured, with the check removed, before this test was written.
    That is why it is a check and not a line in a runbook.
    """
    name = "ix_notifications_email_undelivered"
    down = _alembic("downgrade", "0080")
    assert down.returncode == 0, down.stderr[-800:]

    db = SessionLocal()
    try:
        # exactly what an interrupted CREATE INDEX CONCURRENTLY leaves behind
        db.execute(text(
            f'CREATE INDEX "{name}" ON notifications (kind, created_at) '
            "WHERE target_type IN ('email_failed', 'email_undeliverable')"))
        db.execute(text(
            "UPDATE pg_index SET indisvalid = false WHERE indexrelid = "
            "(SELECT oid FROM pg_class WHERE relname = :n)"), {"n": name})
        db.commit()
    finally:
        db.close()
    version, planted = _snapshot()
    assert version == "0080" and planted[name][1] is False, planted

    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-800:]
    version, healed = _snapshot()
    assert version == _head()
    assert healed[name][1] is True, (
        "the re-run left the index INVALID. CREATE INDEX CONCURRENTLY IF NOT "
        "EXISTS sees the name, skips, and says nothing — so the migration "
        "reports success over an index the planner will never use, and every "
        "query it was built for is back on a sequential scan.")
    assert healed[name][0] == at_the_tip[name][0]
