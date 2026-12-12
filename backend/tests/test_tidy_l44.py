"""L44 · the backend tidy-ups (foxy-extras plans/l44-dashboard-console.md): #639's one terms writer, #633's
`BUYER_ROLE`, #629's breach rule and first-hop copies, #586's chain names, Trap line and policy-save rule, #620's
rolling restart, and two stale lines in billing.

Each test reads the source (or imports a module and compiles a statement); no database. The integration half is
tests/integration/test_l44_backend.py.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
APP = BACKEND / "app"
REPO = BACKEND.parent


def _tree(rel: str) -> ast.Module:
    return ast.parse((APP / rel).read_text(encoding="utf-8"))


def _function(rel: str, name: str) -> ast.FunctionDef:
    return next(n for n in ast.walk(_tree(rel)) if isinstance(n, ast.FunctionDef) and n.name == name)


def _module_names(rel: str) -> set[str]:
    """The names a module binds at its top level (assignments and definitions)."""
    names = set()
    for node in _tree(rel).body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
    return names


# ── #639 · one writer of terms_acceptances ──────────────────────────────────────────────────────────────────────────

def test_terms_acceptances_has_one_writer_and_no_import_time_copy_of_the_versions():
    """`terms.record_acceptance` holds the ON CONFLICT rule; the welcome route and a Google sign-up both call it.
    `auth_google` imported TERMS_VERSION and PRIVACY_VERSION by value, a copy taken at import time."""
    writers = []
    for path in APP.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and (
                    getattr(node.func, "id", None) == "TermsAcceptance"
                    or (getattr(node.func, "id", None) == "insert" and node.args
                        and getattr(node.args[0], "id", None) == "TermsAcceptance")):
                writers.append(path.relative_to(APP).as_posix())
    assert writers == ["routers/terms.py"], f"terms_acceptances is written from {writers}"
    helper = _function("routers/terms.py", "record_acceptance")
    assert "on_conflict_do_nothing" in ast.unparse(helper), "the helper does not hold the one-row-per-pair rule"
    for rel in ("routers/terms.py", "routers/auth_google.py"):
        calls = [n for n in ast.walk(_tree(rel)) if isinstance(n, ast.Call)
                 and ast.unparse(n.func).endswith("record_acceptance")]
        assert calls, f"{rel} does not write through record_acceptance"
    imported = {a.name for n in ast.walk(_tree("routers/auth_google.py")) if isinstance(n, ast.ImportFrom)
                for a in n.names}
    assert not imported & {"TERMS_VERSION", "PRIVACY_VERSION"}, "auth_google still copies the versions at import"


# ── #633 · BUYER_ROLE: the lock reasons are an explicit set ────────────────────────────────────────────────────────

def test_every_condition_reason_is_in_an_explicit_set():
    """The lock-reason scans read every `NAME = "value"` line, so `BUYER_ROLE = "admin"` stayed out of them only by
    its trailing comment. `LOCK_REASONS` (what a client words) and `CAPTURE_ONLY` (an ingest 402, never a lock) name
    them, and the scans read those two sets by name now (the dashboard's test_d4_payment_lock.py and the desktop's
    test_lock_402_reasons.py, with `ast`); every `Condition(...)` the module builds carries one of them, or `NONE`."""
    from app import billing_state as bs
    assert isinstance(bs.LOCK_REASONS, frozenset) and isinstance(bs.CAPTURE_ONLY, frozenset)
    assert not bs.LOCK_REASONS & bs.CAPTURE_ONLY
    built = {getattr(bs, n.args[0].id) for n in ast.walk(_tree("billing_state.py"))
             if isinstance(n, ast.Call) and getattr(n.func, "id", None) == "Condition"}
    assert built - {bs.NONE} == bs.LOCK_REASONS | bs.CAPTURE_ONLY, sorted(built)
    assert bs.BUYER_ROLE not in bs.LOCK_REASONS | bs.CAPTURE_ONLY


# ── #629 · the breach rule, and the first hop ──────────────────────────────────────────────────────────────────────

def test_the_breach_rule_has_no_aliases():
    """`is_breach`, `BREACH_SQL` and `logs.BADGE_BREACH` are the one rule in Python, raw SQL and the ORM. The aliases
    went: `admin_orgs._breach_filter()`, `analytics._BREACH`, and `logs._BREACH`, which was the bare flag under the
    name analytics gave the badge's rule."""
    assert "_breach_filter" not in _module_names("routers/admin_orgs.py")
    assert "_BREACH" not in _module_names("routers/analytics.py")
    assert "_BREACH" not in _module_names("routers/logs.py")


def test_the_seven_day_bars_evaluate_the_category_once_a_row():
    """The bars counted `_CATEGORY == cat` six times over: six CASE evaluations a row. Grouped by day and category,
    one."""
    from sqlalchemy.dialects import postgresql
    from app.routers import logs
    sql = str(logs._activity_7d_select("00000000-0000-0000-0000-000000000000").compile(dialect=postgresql.dialect()))
    assert sql.count("CASE") == 1, sql


def test_the_staff_audit_row_reads_the_one_address_rule():
    """`admin_audit.client_ip` was a third copy of the first-hop rule (`ip_allow.client_ip`, which the admin guard
    and the customer side read); it keeps only its own 64-character cap and its None. L46 · #485 · that rule is now
    the address uvicorn resolved, never the raw header (tests/test_l46_backend_ops.py)."""
    src = (APP / "admin_audit.py").read_text(encoding="utf-8")
    assert 'split(",")' not in src and "ip_allow.client_ip(request)" in src, "admin_audit parses an address itself"
    from types import SimpleNamespace
    from app.admin_audit import client_ip

    def req(xff=None, host=None):
        return SimpleNamespace(headers={"x-forwarded-for": xff} if xff else {},
                               client=SimpleNamespace(host=host) if host else None)
    assert client_ip(req("203.0.113.9, 10.0.0.1", "10.0.0.2")) == "10.0.0.2"
    assert client_ip(req(host="a" * 70)) == "a" * 64
    assert client_ip(req(host="198.51.100.4")) == "198.51.100.4"
    assert client_ip(req()) is None
    assert client_ip(req("203.0.113.9")) is None


# ── #586 · the chain's names, the Trap, the policy save ────────────────────────────────────────────────────────────

def test_the_env_example_says_what_raising_the_staff_retention_does():
    """Raising ADMIN_ACTIONS_RETENTION_DAYS after a purge reads as a staff-chain break, and refuses new anchors,
    until the anchors that purge saw age past the new window. Lowering it is safe. The operator reads it beside the
    setting."""
    text = (REPO / "deploy" / ".env.example").read_text(encoding="utf-8")
    block = text.split("ADMIN_ACTIONS_RETENTION_DAYS=")[0].rsplit("\n\n", 1)[-1].lower()
    assert "raising" in block and "break" in block and "lowering" in block, block


def test_update_policies_writes_absent_keeps_the_stored_value_one_way():
    """"Absent keeps the stored value" was written four ways (`sent`, `body.model_fields_set`, a ternary, a
    pass-through); one set of sent fields, read one way."""
    src = ast.unparse(_function("routers/policies.py", "update_policies"))
    assert src.count("model_fields_set") == 1, "update_policies reads the sent fields more than once"
    assert not re.search(r"if '\w+' in body\.", src)


# ── #620 · the rolling restart's pepper edge, in the runbook ───────────────────────────────────────────────────────

def test_the_rotation_runbook_says_restart_every_api_process_together():
    """A process still on the old pepper cannot authenticate a key a process on the new one has moved. Production
    runs one API process and one worker, recreated by one command; the runbook says why they go together, with its
    proof."""
    text = (REPO / "deploy" / "SECRET_ROTATION_RUNBOOK.md").read_text(encoding="utf-8")
    section = text.split("## API_KEY_PEPPER", 1)[1].split("\n## ", 1)[0]
    flat = " ".join(section.split()).lower()
    assert "never one at a time" in flat and "rolling restart" in flat, "the runbook does not say restart together"
    assert "test_a_process_still_on_the_old_pepper_cannot_authenticate_a_moved_key" in section


# ── L44 rework 1 · R4, R5, R7 ──────────────────────────────────────────────────────────────────────────────────────

def test_the_anchor_check_lists_the_kinds_it_returns():
    """R4 · `verify_admin_anchor`'s docstring lists its ok=False kinds; it returns the walk's own since R3. L46 ·
    #640 · the clean walk to another root is `modified` now, so that kind's own name is gone."""
    doc = ast.get_docstring(_function("admin_chain.py", "verify_admin_anchor"))
    for kind in ("truncated", "modified", "out_of_order", "missing"):
        assert f"kind='{kind}'" in doc, f"the docstring does not list {kind}"
    assert "root_mismatch" not in doc


def test_logs_lines_this_lane_wrote_fit_120():
    """R5 · `BADGE_BREACH`'s line was 128 wide. The only lines of logs.py over 120 are the two older than L44 (a
    banner rule and the export's docstring)."""
    wide = [line for line in (APP / "routers" / "logs.py").read_text(encoding="utf-8").splitlines() if len(line) > 120]
    assert all(line.lstrip().startswith("# ─") or "3,000,000 rows" in line for line in wide), wide


def test_the_cross_org_comment_names_the_concurrent_set_plan():
    """R7 · `_refuse_a_taken_reference` reads before the write, so two staff applying one reference to two
    workspaces at once both pass it, and the second lands on the global UNIQUE here."""
    fn = _function("billing_state.py", "record_payment")
    lines = (APP / "billing_state.py").read_text(encoding="utf-8").splitlines()[fn.lineno - 1:fn.end_lineno]
    flat = " ".join(" ".join(lines).split())
    assert "at once" in flat and "UNIQUE" in flat and "_refuse_a_taken_reference" in flat, flat[-900:]


# ── stale lines ────────────────────────────────────────────────────────────────────────────────────────────────────

def test_record_payment_says_where_a_taken_reference_is_refused():
    """#629/#633 · Set plan refuses a reference another workspace's receipt holds (409) before it records, so
    `record_payment`'s cross-org branch is reached only by a processor's replay, not by staff reusing a reference."""
    src = ast.unparse(_function("billing_state.py", "record_payment"))
    flat = " ".join((APP / "billing_state.py").read_text(encoding="utf-8").split())
    assert "a staff member reusing one reference across two orgs" not in flat
    assert "_refuse_a_taken_reference" in flat and "record_payment" in src


def test_billing_plans_fits_the_line_width():
    """#633 · one `billing_plans` docstring line was 120 wide."""
    lines = (APP / "routers" / "billing.py").read_text(encoding="utf-8").splitlines()
    fn = _function("routers/billing.py", "billing_plans")
    wide = [i for i in range(fn.lineno, fn.end_lineno + 1) if len(lines[i - 1]) > 119]
    assert not wide, wide
