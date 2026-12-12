"""#407 · the index migrations do not hang sign-ins, and future ones cannot.

`op.create_index(...)` issues a plain `CREATE INDEX`, which holds a SHARE lock
on the table for the whole build. A SHARE lock blocks every `INSERT`, and
`user_notifications.stage_new_device_alert` inserts into `notifications` on the
INLINE SIGN-IN PATH — so a deploy carrying 0079, 0080 or 0081 does not make
sign-ins slower, it makes them HANG until the build finishes.

⚠ WHAT THIS FILE CAN AND CANNOT PROVE, stated rather than blurred.

It CANNOT prove the absence of a lock. Doing that honestly needs two concurrent
sessions, a table big enough for the build to outlast the probe, and a timing
assumption — which on a shared laptop is a flaky test that would be silenced
within a month, not a guard. What it proves instead is the thing the absence of
the lock follows from: the exact DDL the migrations issue. `CREATE INDEX
CONCURRENTLY` not blocking writers is Postgres's documented behaviour, and the
statement text is a fact a test can hold.

So:

* `test_the_ddl_*` capture what each revision actually sends, by running its
  `upgrade()` and `downgrade()` against a recording double. Not a paraphrase of
  the source — the statements.
* `test_an_index_migration_after_0079_*` is the part that survives this batch: a
  scan of `migrations/versions/` that refuses a NEW revision adding an index to
  a table it did not also create in the same file. The three that existed are
  fixed; the next one cannot regress, which is the actual ask of #407 ("covers
  all three migrations", and the table only grows).
* the down/up replay and the INVALID-index recovery run against a real database
  in `tests/integration/test_concurrent_index_replay.py`; a mock cannot say
  whether Postgres accepted the statement.
"""

from __future__ import annotations

import ast
import contextlib
import importlib.util
import re
import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
VERSIONS = BACKEND / "migrations" / "versions"

#: The revision from which a new index on an existing table must be built
#: concurrently. 0079 is the first of the three #407 was filed about; every
#: revision before it predates the rule and is left as written, because
#: rewriting applied history to satisfy a guard is not the same as fixing it.
CONCURRENT_FROM = "0079"


class _Recorder:
    """Stands in for `alembic.op` and keeps every statement it is handed."""

    def __init__(self):
        self.statements: list[str] = []
        self.autocommit_blocks = 0

    # op.get_bind() -> this same object, whose exec_driver_sql records
    def get_bind(self):
        return self

    def exec_driver_sql(self, sql):
        self.statements.append(" ".join(str(sql).split()))

    def execute(self, _stmt, _params=None):
        """The INVALID-index probe. It answers "no invalid index here", which is
        the ordinary case; the other branch is exercised against a real
        database, where the catalogue can actually hold one."""
        return self

    def scalar(self):
        return None

    def get_context(self):
        return self

    @contextlib.contextmanager
    def autocommit_block(self):
        self.autocommit_blocks += 1
        yield

    # anything a migration might reach for that this test did not anticipate
    def __getattr__(self, name):
        raise AssertionError(
            f"the migration called op.{name}(), which this recorder does not "
            f"model — if that is a new DDL statement, assert it here")


def _load(prefix: str):
    """Import one revision module by its filename prefix."""
    path = next(VERSIONS.glob(f"{prefix}_*.py"))
    spec = importlib.util.spec_from_file_location(f"_rev_{prefix}", path)
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(BACKEND))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.pop(0)
    return module


def _ddl(prefix: str, direction: str) -> list[str]:
    """The statements `<prefix>.<direction>()` issues, with `op` replaced."""
    from migrations import concurrent_index

    module = _load(prefix)
    recorder = _Recorder()
    original = concurrent_index.op
    concurrent_index.op = recorder
    # #524 · a revision that also asks the database something first (0093's duplicate check) gets the recorder too.
    if hasattr(module, "op"):
        module.op = recorder
    try:
        getattr(module, direction)()
    finally:
        concurrent_index.op = original
    assert recorder.autocommit_blocks, (
        f"{prefix}.{direction}() issued its DDL inside alembic's transaction. "
        "CREATE/DROP INDEX CONCURRENTLY is rejected there.")
    return recorder.statements


@pytest.fixture(autouse=True)
def _backend_on_path():
    sys.path.insert(0, str(BACKEND))
    yield
    with contextlib.suppress(ValueError):
        sys.path.remove(str(BACKEND))


# ── the statements each revision sends ──────────────────────────────────────
def test_the_ddl_0079_sends_is_concurrent():
    assert _ddl("0079", "upgrade") == [
        'CREATE INDEX CONCURRENTLY IF NOT EXISTS "ix_notifications_email_pending" '
        'ON "notifications" ("kind", "created_at") '
        "WHERE target_type = 'email_pending' AND user_id IS NULL"]
    assert _ddl("0079", "downgrade") == [
        'DROP INDEX CONCURRENTLY IF EXISTS "ix_notifications_email_pending"']


def test_the_ddl_0080_sends_is_concurrent():
    assert _ddl("0080", "upgrade") == [
        'CREATE INDEX CONCURRENTLY IF NOT EXISTS '
        '"ix_notifications_email_pending_user" '
        'ON "notifications" ("kind", "created_at") '
        "WHERE target_type = 'email_pending' AND user_id IS NOT NULL"]
    assert _ddl("0080", "downgrade") == [
        'DROP INDEX CONCURRENTLY IF EXISTS "ix_notifications_email_pending_user"']


def test_the_ddl_0081_sends_is_concurrent_on_both_tables():
    where = "WHERE target_type IN ('email_failed', 'email_undeliverable')"
    assert _ddl("0081", "upgrade") == [
        'CREATE INDEX CONCURRENTLY IF NOT EXISTS '
        '"ix_notifications_email_undelivered" '
        f'ON "notifications" ("kind", "created_at") {where}',
        'CREATE INDEX CONCURRENTLY IF NOT EXISTS '
        '"ix_staff_notifications_email_undelivered" '
        f'ON "staff_notifications" ("kind", "created_at") {where}']
    assert _ddl("0081", "downgrade") == [
        'DROP INDEX CONCURRENTLY IF EXISTS "ix_staff_notifications_email_undelivered"',
        'DROP INDEX CONCURRENTLY IF EXISTS "ix_notifications_email_undelivered"']


def test_the_ddl_0093_sends_a_unique_concurrent_build():
    """#524 · one `human_review_resolved` event per review, in the schema: a partial UNIQUE index, built concurrently
    (the worker inserts `verdict` events into `audit_events`), through the helper's `unique` flag."""
    assert _ddl("0093", "upgrade") == [
        'CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS "uq_audit_events_review_resolution" '
        'ON "audit_events" ("audit_log_id") '
        "WHERE event_type = 'human_review_resolved'"]
    assert _ddl("0093", "downgrade") == [
        'DROP INDEX CONCURRENTLY IF EXISTS "uq_audit_events_review_resolution"']


def test_an_interrupted_build_is_cleaned_up_before_the_next_one():
    """The recorder above answers "no invalid index", so the DROP does not
    appear in the statements. This asserts the branch EXISTS — the behaviour is
    proved against a real catalogue in the integration replay, with a negative
    control that shows removing it makes the migration report success over an
    index the planner will never use."""
    from migrations import concurrent_index

    source = Path(concurrent_index.__file__).read_text(encoding="utf-8")
    assert "_invalid_index_exists" in source
    assert "DROP INDEX CONCURRENTLY IF EXISTS" in source
    assert "NOT i.indisvalid" in source, (
        "the invalid-index probe no longer asks about indisvalid, so an "
        "interrupted build is no longer cleaned up")


# ── and no new revision may go back to a blocking build ─────────────────────
def _created_tables(tree: ast.Module) -> set[str]:
    """Tables this revision creates itself — an index on one of those is built
    on an empty table nobody can be writing to, and needs nothing special."""
    return {node.args[0].value
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "create_table"
            and node.args and isinstance(node.args[0], ast.Constant)}


#: #591 · index DDL in a raw statement: a build (its table) or a drop, not CONCURRENTLY.
_RAW_INDEX_DDL = re.compile(
    r"\b(?:CREATE\s+(?:UNIQUE\s+)?INDEX(?!\s+CONCURRENTLY)\b.*?\bON\s+(?:ONLY\s+)?\"?(<formatted>|\w+)\"?"
    r"|DROP\s+INDEX(?!\s+CONCURRENTLY)\b)", re.I | re.S)


def _raw_sql(node: ast.Call) -> str | None:
    """The statement an `execute(...)` or `exec_driver_sql(...)` sends, as a plain string, `text(...)` or an f-string
    (each formatted part read as `<formatted>`: a name this scan cannot know); None if it is none of those."""
    arg = node.args[0] if node.args else None
    if isinstance(arg, ast.Call) and getattr(arg.func, "attr", getattr(arg.func, "id", None)) == "text" and arg.args:
        arg = arg.args[0]
    if isinstance(arg, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "<formatted>" for v in arg.values)
    return arg.value if isinstance(arg, ast.Constant) and isinstance(arg.value, str) else None


def _blocking_index_calls(tree: ast.Module, created: set[str]):
    """`op.create_index(...)` / `op.drop_index(...)` on a pre-existing table, and (#591) the same DDL sent raw through
    `op.execute(...)`."""
    out = []
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("execute", "exec_driver_sql")):
            sql = _raw_sql(node)
            match = _RAW_INDEX_DDL.search(sql or "")
            if match and match.group(1) not in created:
                out.append((node.lineno, "execute", match.group(1)))
            continue
        if not (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("create_index", "drop_index")):
            continue
        table = None
        if node.func.attr == "create_index" and len(node.args) > 1:
            table = node.args[1].value if isinstance(node.args[1], ast.Constant) else None
        for kw in node.keywords:
            if kw.arg == "table_name" and isinstance(kw.value, ast.Constant):
                table = kw.value.value
        if table not in created:
            out.append((node.lineno, node.func.attr, table))
    return out


def test_an_index_migration_after_0079_cannot_go_back_to_a_blocking_build():
    """DERIVED, not a list. Every revision from 0079 on is scanned, so the guard
    covers the revision somebody writes next month without anyone adding it
    here — which is the only way #407 stays closed on a table that only grows.

    An index on a table the SAME revision creates is exempt: nothing can be
    writing to a table that did not exist a statement ago, and requiring
    CONCURRENTLY there would be cargo cult.
    """
    offenders = []
    for path in sorted(VERSIONS.glob("*.py")):
        revision = path.name.split("_")[0]
        if revision < CONCURRENT_FROM:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        created = _created_tables(tree)
        for lineno, call, table in _blocking_index_calls(tree, created):
            offenders.append(f"{path.name}:{lineno} op.{call}() on {table!r}")
    assert not offenders, (
        "these build or drop an index on a table that already holds rows, which "
        "takes a lock that blocks writers — and `notifications` is written on "
        "the inline sign-in path, so the deploy hangs authentication rather "
        "than slowing it (#407):\n  " + "\n  ".join(offenders)
        + "\nUse migrations/concurrent_index.py instead.")


def test_the_scan_would_actually_see_a_blocking_call():
    """The control. A scan that matches nothing passes the test above forever.

    Rather than trusting the extraction, this runs it over the revisions BEFORE
    the cut-off, where blocking calls are known to exist and are deliberately
    left alone — if it finds none there, the AST walk has stopped working.
    """
    found = []
    for path in sorted(VERSIONS.glob("*.py")):
        if path.name.split("_")[0] >= CONCURRENT_FROM:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        found += _blocking_index_calls(tree, _created_tables(tree))
    assert found, (
        "the scan finds no blocking index call anywhere in the revisions that "
        "predate the rule, so it is no longer able to find one at all")


def test_the_scan_sees_an_index_built_through_raw_sql():
    """#591 · the scan read `op.create_index` and `op.drop_index` only, so an index built with
    `op.execute("CREATE INDEX ...")` (as 0013, 0014, 0070 and 0077 did, before the rule) passed it unseen. A
    raw statement is read for its DDL: a plain build or drop on an existing table is refused, CONCURRENTLY is not,
    and a table the same revision creates is exempt. Code review of L22: whatever sends it (`op.execute`, a bind's
    `execute` or `exec_driver_sql`), and an f-string's formatted part stands for a table this file cannot name."""
    source = '''op.execute('CREATE INDEX ix_a ON notifications (kind)')
op.execute(sa.text('CREATE UNIQUE INDEX ix_b ON "users" (email)'))
op.execute('DROP INDEX IF EXISTS ix_c')
op.execute('CREATE INDEX CONCURRENTLY ix_d ON notifications (kind)')
op.execute('CREATE INDEX ix_e ON fresh (x)')
op.execute('UPDATE notifications SET kind = kind')
bind.execute(sa.text('CREATE INDEX ix_f ON audit_events (org_id)'))
op.get_bind().exec_driver_sql('DROP INDEX ix_g')
bind.execute(sa.text(f'CREATE INDEX ix_h ON {table} (x)'))
bind.execute(sa.text(f'SELECT count(*) FROM {table} WHERE {column} IS NOT NULL'))
'''
    found = _blocking_index_calls(ast.parse(source), {"fresh"})
    assert [(line, table) for line, _, table in found] == [
        (1, "notifications"), (2, "users"), (3, None), (7, "audit_events"), (8, None), (9, "<formatted>")], found


def test_the_three_revisions_import_the_helper_rather_than_op():
    """A revision that still imports `op` for indexes is one edit away from
    using it. These three carry the reasoning in their docstrings; this pins
    that they carry the implementation too."""
    for prefix in ("0079", "0080", "0081"):
        path = next(VERSIONS.glob(f"{prefix}_*.py"))
        source = path.read_text(encoding="utf-8")
        body = source.split('"""', 2)[-1]          # past the module docstring
        assert "concurrent_index import" in body, f"{path.name}"
        assert not re.search(r"\bop\.(create|drop)_index\b", body), path.name
