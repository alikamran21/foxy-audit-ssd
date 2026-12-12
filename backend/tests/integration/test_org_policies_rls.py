"""#6 · org_policies is tenant-isolated like every other org-scoped table.

It was the one org-scoped table with no RLS and no note saying why -- org_id
is its PRIMARY KEY, and its sibling org_sequences has had the policy since
0035. Not exploitable through the product: every read is a `db.get` by an
authenticated org id. The exposure was structural: a `select(OrgPolicy)` that
forgot its filter would have read across tenants silently, where the same
mistake on the thirteen policy-bearing tables returns nothing. 0076 closes it.

Both halves measured: the cross-tenant read a confined, scoped session can
no longer make, and every product path that touches the row still working
under the policy -- the PUT, and the ingest that CREATES the row (WITH CHECK).
"""

from __future__ import annotations

import hashlib
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DataError

from app.db import SessionLocal

CONFINED = 'SET LOCAL ROLE "foxy_app"'


def _scoped(db, org_id: str | None):
    db.execute(text(CONFINED))
    if org_id is not None:
        db.execute(text("SELECT set_config('app.current_org', :o, true)"), {"o": org_id})


def _ingest(client, org):
    h = hashlib.sha256(f"{uuid.uuid4()}".encode()).hexdigest()
    return client.post("/v1/logs/batch", headers=org["auth"], json=[{
        "prompt_hash": h, "response_hash": h, "token_count": 8, "policy_tag": "test",
    }])


def test_org_policies_carries_the_tenant_policy() -> None:
    """The catalog: ENABLE + FORCE and the isolation policy, by name, with the
    same predicate as its siblings -- read from pg_policies, not restated."""
    db = SessionLocal()
    try:
        rls, force = db.execute(text(
            "SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
            "WHERE relname = 'org_policies'")).one()
        pols = db.execute(text(
            "SELECT policyname, qual, with_check FROM pg_policies "
            "WHERE tablename = 'org_policies'")).all()
        sibling = db.execute(text(
            "SELECT qual FROM pg_policies WHERE tablename = 'org_sequences'")).scalar_one()
    finally:
        db.close()
    assert rls and force, "org_policies is not under FORCE ROW LEVEL SECURITY"
    assert [p[0] for p in pols] == ["org_policy_isolation"], pols
    assert pols[0][1] == sibling and pols[0][2] == sibling, (
        "org_policies' predicate differs from org_sequences': %r vs %r" % (pols[0], sibling))


def test_a_scoped_session_sees_only_its_own_policy_row(make_org, login) -> None:
    """THE READ THE POLICY EXISTS TO STOP. Two orgs, each with a row (the GET
    creates it); a confined session scoped to the first counts ONE, and an
    unscoped confined session counts NONE -- where an unfiltered SELECT used to
    return both. Written as the raw query a forgotten filter would run."""
    a, b = make_org(access="demo"), make_org(access="demo")
    for org in (a, b):
        c = login(org["admin_email"], org["admin_password"])
        assert c.get("/v1/policies").status_code == 200
    db = SessionLocal()
    try:
        both = db.execute(text(
            "SELECT count(*) FROM org_policies WHERE org_id IN (:a, :b)"
        ), {"a": a["org_id"], "b": b["org_id"]}).scalar_one()
        assert both == 2, "the premise was never established"
        db.rollback()

        _scoped(db, a["org_id"])
        assert db.execute(text("SELECT count(*) FROM org_policies")).scalar_one() == 1
        assert str(db.execute(text("SELECT org_id FROM org_policies")).scalar_one()) == a["org_id"]
        db.rollback()

        _scoped(db, None)
        # Two honest answers, both "cannot see across tenants": zero rows on a
        # fresh connection (the GUC is NULL), or a DataError on a recycled one
        # (a GUC once set and reset reads back as '' and ''::uuid raises) --
        # the pair test_rls_visibility documents. Rows is the failure.
        try:
            unscoped = db.execute(text("SELECT count(*) FROM org_policies")).scalar_one()
        except DataError:
            unscoped = 0
        assert unscoped == 0, (
            "an unscoped confined session can read org_policies across tenants")
    finally:
        db.rollback()
        db.close()


def test_the_product_paths_still_reach_the_row_under_the_policy(make_org, login, client) -> None:
    """The safety claim #6 made and never ran: every consumer already satisfies
    the predicate. The two request-path writers are exercised -- the PUT that
    updates and the first ingest that CREATES the row (the WITH CHECK half) --
    on a fresh org that has never had a policy row."""
    org = make_org(access="demo")
    assert _ingest(client, org).status_code == 202, "ingest cannot create org_policies under RLS"
    db = SessionLocal()
    try:
        assert db.execute(text(
            "SELECT count(*) FROM org_policies WHERE org_id = :o"
        ), {"o": org["org_id"]}).scalar_one() == 1
    finally:
        db.close()
    c = login(org["admin_email"], org["admin_password"])
    body = c.get("/v1/policies").json()
    body["enforcement_mode"] = "block"
    assert c.put("/v1/policies", json=body).status_code == 200
    assert c.get("/v1/policies").json()["enforcement_mode"] == "block"
