"""L55 · the Compliance Passport's "Platform proof for the period" (f5-live-proof.md, section 6.3, 6 and Amendment 3, 6).

After the public anchor section, the Passport reports Live proof's results recorded in its period: per check, in plain
words, how many runs, how many passed, failed, or neither (not run or not set up), and the period's newest result with
its time and `evidence_hash`, so an auditor can match it against the account export. A period with no result says
Live proof did not run in it. Sections 06 and 07 keep their numbers; the two after the new one move down by one.

D6 · the document id is derived from what the document reports: the period's proof results join it (as the hash of
the section's canonical form) only when the period has any, so a period without results keeps the id it always had.
"""

from __future__ import annotations

import hashlib
import html
import re
import sys
import uuid
from datetime import datetime, timedelta, timezone

from app.db import SessionLocal


def _stub_renderer(monkeypatch) -> dict:
    captured: dict = {}

    class _FakeHTML:
        def __init__(self, string=None, **kw):
            captured["html"] = string

        def write_pdf(self):
            return b"%PDF-1.7\nstub\n%%EOF"

    fake = type(sys)("weasyprint")
    fake.HTML = _FakeHTML
    monkeypatch.setitem(sys.modules, "weasyprint", fake)
    return captured


def _html(client, org, monkeypatch, **params) -> str:
    captured = _stub_renderer(monkeypatch)
    r = client.post("/v1/passport", headers=org["auth"], params=params)
    assert r.status_code == 200, r.text
    return captured["html"]


def _flat(page: str) -> str:
    """The text as a reader sees it: tags out, entities resolved (Jinja escapes an apostrophe), spaces folded."""
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page)))


def _record(org_id, check, result, at, evidence=None):
    from app import proof
    db = SessionLocal()
    try:
        proof.record(db, check, None if org_id is None else uuid.UUID(str(org_id)),
                     proof.Outcome(result, evidence or {"n": 1}), at)
        db.commit()
    finally:
        db.close()


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _section(html: str) -> str:
    start = html.index("Platform proof for the period")
    return html[start:html.index("</section>", start)]


def test_the_section_counts_each_checks_results_in_the_period_and_names_the_newest(make_org, client, monkeypatch):
    from app import proof
    org = make_org(access="demo")
    now = _now()
    _record(org["org_id"], "chain", "pass", now - timedelta(days=2))
    _record(org["org_id"], "chain", "pass", now - timedelta(hours=1))
    _record(org["org_id"], "anchor", "fail", now - timedelta(hours=1))
    _record(None, "restore", "pass", now - timedelta(hours=3))
    _record(org["org_id"], "grading", "pass", now - timedelta(days=60))          # outside the 30-day period
    html = _html(client, org, monkeypatch)
    sec = _flat(_section(html))
    plain = proof.PLAIN
    for check in proof.CHECKS:
        assert plain[check] in sec, (check, sec)
    newest_chain = _scalar_hash(org["org_id"], "chain")
    assert newest_chain in sec, "the period's newest chain result's evidence hash is not printed"
    assert re.search(re.escape(plain["chain"]) + r" 2 2 0 0 Passed", sec), sec
    assert re.search(re.escape(plain["anchor"]) + r" 1 0 1 0 Failed", sec), sec
    assert re.search(re.escape(plain["restore"]) + r" \(Foxy platform\) 1 1 0 0 Passed", sec), sec
    assert re.search(re.escape(plain["grading"]) + r" 0 0 0 0 No result in this period", sec), sec


def _scalar_hash(org_id, check):
    from sqlalchemy import text
    from app.db import engine
    with engine.connect() as conn:
        return conn.execute(text("SELECT evidence_hash FROM proof_checks WHERE org_id = :o AND check_name = :c "
                                 "ORDER BY ran_at DESC LIMIT 1"), {"o": org_id, "c": check}).scalar()


def test_a_period_without_results_says_live_proof_did_not_run_and_keeps_its_id(make_org, client, monkeypatch):
    from app.chain import GENESIS_HASH
    org = make_org(access="demo")
    _record(org["org_id"], "chain", "pass", _now())                      # outside the period asked for
    html = _html(client, org, monkeypatch, date_from="2026-01-01", date_to="2026-01-31")
    assert "Live proof did not run in this period" in _flat(_section(html))
    material = f"{org['org_id']}|2026-01-01|2026-01-31|{GENESIS_HASH}".encode("utf-8")
    assert "FA-" + hashlib.sha256(material).hexdigest()[:12].upper() in html


def test_the_proof_results_join_the_document_id_only_when_the_period_has_some(make_org, client, monkeypatch):
    org = make_org(access="demo")
    first = re.search(r"FA-[0-9A-F]{12}", _html(client, org, monkeypatch)).group(0)
    _record(org["org_id"], "chain", "pass", _now() - timedelta(minutes=5))
    second = re.search(r"FA-[0-9A-F]{12}", _html(client, org, monkeypatch)).group(0)
    assert first != second, "a period whose proof results changed kept its document id"
    third = re.search(r"FA-[0-9A-F]{12}", _html(client, org, monkeypatch)).group(0)
    assert second == third, "the same period and the same results gave two ids"


def test_the_sections_after_it_move_down_by_one(make_org, client, monkeypatch):
    org = make_org(access="demo")
    flat = _flat(_html(client, org, monkeypatch))          # no anchor: the anchor section is absent
    assert re.search(r"07 Platform proof for the period", flat), flat[:400]
    assert re.search(r"08 What this evidences", flat) and re.search(r"09 How to verify this independently", flat)


# ── rework 1 (Amendment 4, R3): the section reads only what it reports ─────────────────────────────────────────────

def _statements_during(fn):
    """Run `fn` and return (sql, rows fetched) for each statement it sent."""
    from sqlalchemy import event
    from app.db import engine
    seen: list[list] = []

    def before(conn, cursor, statement, params, context, executemany):
        seen.append([statement, 0])

    def after(conn, cursor, statement, params, context, executemany):
        seen[-1][1] = max(cursor.rowcount or 0, 0)

    event.listen(engine, "before_cursor_execute", before)
    event.listen(engine, "after_cursor_execute", after)
    try:
        fn()
    finally:
        event.remove(engine, "before_cursor_execute", before)
        event.remove(engine, "after_cursor_execute", after)
    return seen


def test_r3_the_section_never_reads_the_evidence_and_reads_a_row_per_check_not_per_result(make_org):
    """R3 · a one-year Passport loaded every result of the period with its evidence to count them (about 79,000 rows).
    The counts and the newest row's result, time and hash come from SQL; the `evidence` column is never read."""
    from app import proof
    from app.routers.passport import _platform_proof
    org = make_org(access="demo")
    now = _now()
    for n in range(30):
        _record(org["org_id"], "chain", "pass" if n % 3 else "fail", now - timedelta(hours=n + 1))
        _record(None, "restore", "pass", now - timedelta(hours=n + 1))
    db = SessionLocal()
    try:
        out = {}
        seen = _statements_during(lambda: out.update(_platform_proof(
            db, uuid.UUID(org["org_id"]), now - timedelta(days=2), now)))
    finally:
        db.close()
    proofish = [(s, n) for s, n in seen if "proof_checks" in s]
    assert proofish, seen
    for sql, _ in proofish:
        assert not re.search(r"\bevidence\b", sql), f"the section read the evidence column: {sql}"
    fetched = sum(n for _, n in proofish)
    assert fetched <= 2 * len(proof.CHECKS), f"{fetched} rows read to report {len(proof.CHECKS)} checks"
    by = {r["check"]: r for r in out["rows"]}
    assert (by["chain"]["runs"], by["chain"]["passed"], by["chain"]["failed"]) == (30, 20, 10), by["chain"]
    assert (by["restore"]["runs"], by["restore"]["passed"]) == (30, 30), by["restore"]


def _fixture_row(model_name, check, result, at, h, org_id=None):
    from app import models
    model = getattr(models, model_name)
    extra = {"org_id": uuid.UUID(str(org_id))} if org_id else {}
    return model(check_name=check, result=result, ran_at=at, evidence={"n": 1, "secret": "canary-evidence"},
                 evidence_hash=h * 64, **extra)


#: The fixture period's digest, computed by `_platform_proof` at 22d6a95d (before R3): the same rows, the same digest.
PINNED_DIGEST = "439033f18f95c7e9a9aa0d1b212bee8423aa674563e41fc961b40919dd10a4f9"
#: L56 · the same fixture with ten checks: the section gains `egress`'s row (no run in the period), last.
PINNED_DIGEST_TEN = "6d1556c09ffc3d7a837e5aa7cda4eb7ec30e2c3b7cc6fe6219f28c5f345933fe"
#: L62 · the same fixture with thirteen checks: `judge_payload`, `deletion` and `site_security` rows (no run), last.
PINNED_DIGEST_THIRTEEN = "5b940cd3617c53d60e29e05029e9f9899490638612eb75eddcc3720e1cc6573c"
#: L63 · the same fixture with fourteen checks: `evidence_pack`'s row (no run), last.
PINNED_DIGEST_FOURTEEN = "500843f2fca4d16c5450643e4b1ae5cb7e08d0dc374f1640ffc1bac2f332688f"


def test_r3_the_same_rows_give_the_same_digest_as_before(make_org):
    from app.routers.passport import _platform_proof
    org = make_org(access="demo")
    d = lambda day, hour=10: datetime(2025, 3, day, hour, 0, tzinfo=timezone.utc)   # noqa: E731
    rows = [
        _fixture_row("ProofCheck", "chain", "pass", d(2), "a", org["org_id"]),
        _fixture_row("ProofCheck", "chain", "fail", d(5), "b", org["org_id"]),
        _fixture_row("ProofCheck", "chain", "not_run", d(7), "c", org["org_id"]),
        _fixture_row("ProofCheck", "anchor", "pass", d(3), "d", org["org_id"]),
        _fixture_row("ProofCheck", "keys", "not_configured", d(9), "e", org["org_id"]),
        _fixture_row("ProofCheck", "restore", "fail", d(4), "f", org["org_id"]),        # a platform check's name
        _fixture_row("ProofCheck", "grading", "pass", datetime(2025, 4, 1, tzinfo=timezone.utc), "0", org["org_id"]),
        _fixture_row("PlatformProofCheck", "restore", "pass", d(4), "1"),
        _fixture_row("PlatformProofCheck", "restore", "fail", d(10), "2"),
        _fixture_row("PlatformProofCheck", "isolation", "pass", d(11, 23), "3"),
        _fixture_row("PlatformProofCheck", "chain", "fail", d(12), "4"),               # a workspace check's name
    ]
    db = SessionLocal()
    try:
        db.add_all(rows)
        db.commit()
        out = _platform_proof(db, uuid.UUID(org["org_id"]), datetime(2025, 3, 1, tzinfo=timezone.utc),
                              datetime(2025, 4, 1, tzinfo=timezone.utc))
    finally:
        db.close()
    assert out["any"] is True
    assert out["digest"] == PINNED_DIGEST_FOURTEEN, out
    # L56 · the tenth row was the only change then: `egress` with no run, and the first nine still give R3's pin.
    # L62 · the three rows after it were the only change then: the first ten still give L56's pin.
    # L63 · the last row is the only change now: the first thirteen still give L62's pin.
    import hashlib
    from app.proof import canonical_json
    assert [r["check"] for r in out["rows"][-5:]] == ["egress", "judge_payload", "deletion", "site_security",
                                                     "evidence_pack"]
    assert all(r["runs"] == 0 for r in out["rows"][-5:]), out["rows"][-5:]
    assert hashlib.sha256(canonical_json(out["rows"][:13]).encode("utf-8")).hexdigest() == PINNED_DIGEST_THIRTEEN
    assert hashlib.sha256(canonical_json(out["rows"][:10]).encode("utf-8")).hexdigest() == PINNED_DIGEST_TEN
    assert hashlib.sha256(canonical_json(out["rows"][:9]).encode("utf-8")).hexdigest() == PINNED_DIGEST


# ── rework 2 (Amendment 5, R12): two results in one second ─────────────────────────────────────────────────────────

def test_r12_of_two_results_in_one_second_the_higher_id_is_the_newest(make_org):
    """R12 · `ran_at` is to the second and nothing makes it unique, so two results of one check in one second left
    the newest row, and with it the digest and the document id, to the planner. The higher `id` is the newest, twice:
    once written first, once written second, so neither the write order nor the result decides it."""
    from app import models
    from app.routers.passport import _platform_proof
    org = make_org(access="demo")
    base = _now() - timedelta(days=3, seconds=17)
    for model_name, check, org_id in (("ProofCheck", "chain", org["org_id"]), ("PlatformProofCheck", "restore", None)):
        model = getattr(models, model_name)
        extra = {"org_id": uuid.UUID(org_id)} if org_id else {}
        for n, (first, second) in enumerate((("high", "low"), ("low", "high"))):
            at = base + timedelta(hours=n)
            low, high = sorted((uuid.uuid4(), uuid.uuid4()))
            low_result, high_result = ("pass", "fail") if n else ("fail", "pass")
            ids = {"low": (low, low_result), "high": (high, high_result)}
            db = SessionLocal()
            try:
                for which in (first, second):
                    rid, result = ids[which]
                    db.add(model(id=rid, check_name=check, result=result, ran_at=at, evidence={"n": 1},
                                 evidence_hash=hashlib.sha256(str(rid).encode()).hexdigest(), **extra))
                    db.commit()
                out = _platform_proof(db, uuid.UUID(org["org_id"]), at, at + timedelta(seconds=1))
            finally:
                db.close()
            row = {r["check"]: r for r in out["rows"]}[check]
            assert row["runs"] == 2, row
            assert (row["newest_result"], row["newest_hash"]) == (
                ids["high"][1], hashlib.sha256(str(high).encode()).hexdigest()), (model_name, first, row)
