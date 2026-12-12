"""#546 · #525 · #591 · the model declares what the migrations built, on every table it declares.

`models.py` is what an Alembic autogenerate compares the database with, and what a reader takes the schema to be.
On `audit_logs` the migrations made five indexes the model never declared (0005's grading-queue index, 0030's
per-hash lookup, 0035's two client-identity indexes, 0054's per-workspace time window) while the model asked for a
`client_id` index the database has never had; on `known_devices` the model declared none of 0077's five indexes nor
its one-owner CHECK, among them the two partial unique indexes the new-device upsert relies on. An autogenerate
proposed dropping all of them. MAIN's call (2026-10-20): these three tables now, the rest of the drift is #591.

#591 (L22, 2026-10-24) · every table the model declares. At 0093 the rest of the schema differed in 70 places: 29
indexes and 7 unique constraints the model did not declare, 22 model indexes under names the database does not use,
12 columns the model called NOT NULL that the database allows NULL in, and `organizations.name` (TEXT, not VARCHAR).
Fixed on the model's side, MAIN's call: the database is what runs. The tables the database alone has are the traffic
partitions (`traffic_events_default`, `traffic_events_YYYY_MM`, made by 0012 and `usage`) and `alembic_version`.

The check is Alembic's own comparison (types included), limited to the model's tables, which must propose nothing;
plus what it does not compare: CHECK constraints by name (16 more were undeclared at 0093), and each partial index's
predicate.
"""

from __future__ import annotations

import re

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import CheckConstraint, Index, inspect

from app import models  # noqa: F401  (registers every table)
from app.db import Base, engine

TABLES = tuple(sorted(Base.metadata.tables))


def _only_these(name, type_, parent_names):
    return type_ != "table" or name in TABLES


def _proposals() -> list:
    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn, opts={"include_name": _only_these, "compare_type": True})
        diff = compare_metadata(ctx, Base.metadata)
    flat = []
    for op in diff:
        flat.extend(op if isinstance(op, list) else [op])
    return [op for op in flat if _table_of(op) in TABLES]


def _table_of(op):
    obj = op[1] if len(op) > 1 else None
    table = getattr(obj, "table", None)
    if table is not None:
        return table.name
    if isinstance(op, tuple) and len(op) > 2 and isinstance(op[2], str):
        return op[2]                                    # modify_* ops: (kind, schema, table, column, ...)
    return getattr(obj, "name", None)


def _say(op) -> str:
    obj = op[1] if len(op) > 1 else None
    return f"{op[0]} {getattr(getattr(obj, 'table', None), 'name', '')}.{getattr(obj, 'name', op[1:4])}"


def test_an_autogenerate_proposes_nothing_for_any_declared_table():
    proposals = _proposals()
    assert not proposals, ("models.py and the migrated schema disagree; an autogenerate would propose:\n  "
                           + "\n  ".join(_say(op) for op in proposals))


def test_the_scan_sees_a_difference_when_there_is_one():
    """The control: drop one declaration from the model for the length of the check, and it must be proposed."""
    table = Base.metadata.tables["audit_logs"]
    index = next(i for i in table.indexes if i.name == "ix_audit_logs_org_chain_hash")
    table.indexes.discard(index)
    try:
        assert any(op[0] == "remove_index" and op[1].name == "ix_audit_logs_org_chain_hash" for op in _proposals())
    finally:
        table.indexes.add(index)


def test_every_check_constraint_is_declared():
    insp = inspect(engine)
    for name in TABLES:
        in_db = {c["name"] for c in insp.get_check_constraints(name)}
        declared = {c.name for c in Base.metadata.tables[name].constraints if isinstance(c, CheckConstraint)}
        assert in_db == declared, (name, "in the database", sorted(in_db), "declared", sorted(declared))


def _words(sql: str) -> set[str]:
    """What a predicate names: its quoted literals and its column names, however PostgreSQL re-spells the rest."""
    literals = set(re.findall(r"'([^']*)'", sql))
    bare = re.sub(r"'[^']*'", " ", sql)
    names = {w for w in re.findall(r"[a-z_][a-z0-9_]*", bare)
             if w not in {"is", "not", "null", "in", "and", "or", "any", "array", "text", "character", "varying"}}
    return literals | names


def test_every_partial_index_has_the_predicate_the_database_has():
    insp = inspect(engine)
    for name in TABLES:
        in_db = {i["name"]: (i.get("dialect_options") or {}).get("postgresql_where") for i in insp.get_indexes(name)}
        for index in Base.metadata.tables[name].indexes:
            assert isinstance(index, Index)
            where = index.dialect_options["postgresql"].get("where")
            stored = in_db.get(index.name)
            assert (where is None) == (stored is None), (index.name, "declared", where, "in the database", stored)
            if where is not None:
                missing = _words(str(where)) - _words(stored)
                assert not missing, (index.name, "the database's predicate lacks", sorted(missing), stored)
