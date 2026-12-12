"""L48 · the KEK rotation's command, `python -m app.rewrap_secrets`, on real PostgreSQL with real Fernet keys.

Two workspaces hold all five KEK columns (the three BYOK keys, the SSO client secret, a webhook signing key)
encrypted under key A, as production holds them under its one key today. Then, as the runbook's steps do:
`A` alone (`--check` 0), `B,A` (stage: `--check` 1 naming all ten rows, the rewrap moves them), `B` alone (retire:
`--check` 0, and the application's own readers still return every original value). Around that: a second rewrap
changes no byte; a row in the wrong workspace or under no configured key is never written and makes the run exit 1
while the others still move; a save that lands between the command's read and its write keeps the saved value (the
compare-and-set); the refusals; every write runs as the confined role, scoped to its own workspace, on FORCE RLS
tables; and nothing printed or logged carries a key, a plaintext or a ciphertext.

Also the crypto_secrets units that need a real Fernet key (`under_primary`, `rewrap_secret`), which the hermetic
`tests/test_rewrap_keys.py` cannot hold: CI's hermetic job does not install `cryptography`.

Every key and every secret is made at run time. Run alone on the lane database.
"""
from __future__ import annotations

import logging
import os
import re
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from app import rewrap_secrets
from app.config import get_settings
from app.crypto_secrets import (SecretDecryptionError, SecretsNotConfigured, decrypt_secret, encrypt_secret,
                                generate_encryption_key, key_ids, rewrap_secret, under_primary)
from app.db import SessionLocal, engine
from app.judge_routing import _decrypt_optional
from app.models import OrgPolicy, SsoConnection, WebhookSubscription
from app.routers.sso import sso_client_secret
from app.webhook_delivery import webhook_label, webhook_signing_key

_TABLES = ("org_policies", "sso_connections", "webhook_subscriptions")


@pytest.fixture
def keys(monkeypatch):
    """Three fresh keys, and a setter for the deployment's list (the backend reads it on every call)."""
    a, b, c = (generate_encryption_key() for _ in range(3))

    def use(*chosen: str) -> None:
        monkeypatch.setattr(get_settings(), "provider_key_encryption_key", ",".join(chosen))
    use(a)
    return {"A": a, "B": b, "C": c, "use": use}


def _secret(kind: str) -> str:
    return f"{kind}-{os.urandom(12).hex()}"


def _seed(org_id: str) -> dict:
    """All five columns for one workspace, under the deployment's current key list. Returns the plaintexts."""
    oid = uuid.UUID(org_id)
    plain = {k: _secret(k) for k in ("gemini", "openai", "qwen", "sso", "webhook")}
    hook_id = uuid.uuid4()
    domain = f"ws-{uuid.uuid4().hex[:10]}.test"
    db = SessionLocal()
    try:
        db.add(OrgPolicy(org_id=oid, gemini_key_enc=encrypt_secret(plain["gemini"], oid, "gemini"),
                         openai_key_enc=encrypt_secret(plain["openai"], oid, "openai"),
                         qwen_key_enc=encrypt_secret(plain["qwen"], oid, "qwen")))
        db.add(SsoConnection(org_id=oid, email_domain=domain, issuer=f"https://idp.{domain}", client_id="cid",
                             client_secret_key_enc=encrypt_secret(plain["sso"], oid, "sso"), active=True))
        db.add(WebhookSubscription(id=hook_id, org_id=oid, url=f"https://hooks.{domain}/in",
                                   signing_key_enc=encrypt_secret(plain["webhook"], oid, webhook_label(hook_id)),
                                   secret_prefix="whsec_test", events="breach", active=True))
        db.commit()
    finally:
        db.close()
    return {**plain, "org_id": org_id, "hook_id": str(hook_id), "domain": domain}


def _snapshot() -> dict:
    """{(column name, row id): token} for every row holding a ciphertext, read as the superuser (past RLS)."""
    out = {}
    with engine.begin() as conn:
        for c in rewrap_secrets.COLUMNS:
            for row_id, token in conn.execute(text(
                    f"SELECT {c.row_id.key}, {c.enc.key} FROM {c.table} WHERE {c.enc.key} IS NOT NULL")):
                out[(c.name, str(row_id))] = token
    return out


def _readers_return_the_originals(ws: dict) -> None:
    """The application's own three readers, as the worker, sign-in and delivery call them."""
    oid = uuid.UUID(ws["org_id"])
    db = SessionLocal()
    try:
        policy = db.get(OrgPolicy, oid)
        problems: dict = {}
        for provider in ("gemini", "openai", "qwen"):
            got = _decrypt_optional(getattr(policy, f"{provider}_key_enc"), oid, provider, problems)
            assert got == ws[provider], (provider, problems)
        conn = db.query(SsoConnection).filter_by(org_id=oid).one()
        assert sso_client_secret(conn) == ws["sso"]
        sub = db.get(WebhookSubscription, uuid.UUID(ws["hook_id"]))
        assert webhook_signing_key(sub) == ws["webhook"]
    finally:
        db.close()


def _run(capsys, *argv) -> tuple[int, str]:
    code = rewrap_secrets.main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out + captured.err


def _named(out: str, kind: str) -> set[tuple[str, str]]:
    return set(re.findall(rf"^  {kind}: (\S+) (\S+) \(workspace \S+\)$", out, re.M))


def _two(make_org) -> list[dict]:
    return [_seed(make_org()["org_id"]) for _ in range(2)]


# ── the rotation, end to end ─────────────────────────────────────────────────

def test_the_rotation_moves_every_row_and_the_readers_still_work_on_the_new_key_alone(make_org, keys, capsys):
    workspaces = _two(make_org)
    before = _snapshot()
    assert len(before) == 10

    assert _run(capsys, "--check")[0] == 0, "--check failed with every row under the one key"

    keys["use"](keys["B"], keys["A"])
    code, out = _run(capsys, "--check")
    assert code == 1
    assert _named(out, "older") == set(before), "--check did not name every row a later key opens"
    assert _snapshot() == before, "--check changed a row"

    code, out = _run(capsys)
    assert code == 0, out
    after = _snapshot()
    assert set(after) == set(before)
    for row, token in after.items():
        assert token != before[row], f"{row} was not rewrapped"
        assert under_primary(token), f"{row} is not under the first key"

    keys["use"](keys["B"])
    assert _run(capsys, "--check")[0] == 0
    for ws in workspaces:
        _readers_return_the_originals(ws)


def test_a_second_rewrap_changes_no_byte(make_org, keys, capsys):
    _two(make_org)
    keys["use"](keys["B"], keys["A"])
    assert _run(capsys)[0] == 0
    once = _snapshot()
    code, out = _run(capsys)
    assert code == 0 and _snapshot() == once
    assert re.search(r"rewrapped\s+[1-9]", out) is None, out


def test_a_row_in_the_wrong_workspace_or_under_no_key_is_never_written_and_the_rest_still_move(
        make_org, keys, capsys):
    one, two = _two(make_org)
    with engine.begin() as conn:                 # the superuser, as a restore or a hand edit would
        conn.execute(text("UPDATE org_policies SET gemini_key_enc = "
                          "(SELECT gemini_key_enc FROM org_policies WHERE org_id = :a) WHERE org_id = :b"),
                     {"a": one["org_id"], "b": two["org_id"]})
    keys["use"](keys["C"])
    stray = encrypt_secret(_secret("openai"), uuid.UUID(two["org_id"]), "openai")
    keys["use"](keys["A"])
    with engine.begin() as conn:
        conn.execute(text("UPDATE org_policies SET openai_key_enc = :t WHERE org_id = :b"),
                     {"t": stray, "b": two["org_id"]})
    mismatch = ("org_policies.gemini_key_enc", two["org_id"])
    unreadable = ("org_policies.openai_key_enc", two["org_id"])
    before = _snapshot()

    keys["use"](keys["B"], keys["A"])
    code, out = _run(capsys)
    assert code == 1, out
    assert _named(out, "mismatch") == {mismatch} and _named(out, "unreadable") == {unreadable}, out
    after = _snapshot()
    for row in (mismatch, unreadable):
        assert after[row] == before[row], f"{row} was written"
    for row in set(before) - {mismatch, unreadable}:
        assert after[row] != before[row] and under_primary(after[row]), f"{row} did not move"

    code, out = _run(capsys, "--check")
    assert code == 1
    assert _named(out, "mismatch") == {mismatch} and _named(out, "unreadable") == {unreadable}
    assert _named(out, "older") == set()


def test_a_save_between_the_read_and_the_write_keeps_the_saved_value(make_org, keys, capsys, monkeypatch):
    """The compare-and-set: the backend encrypts a save with the first key; the command must not put the old value
    back over it."""
    _two(make_org)
    keys["use"](keys["B"], keys["A"])
    real = rewrap_secrets._compare_and_set
    saved = {}

    def save_first(db, column, row_id, old, new):
        if not saved:
            value = _secret("saved")
            with engine.begin() as conn:         # another connection: the dashboard's save, committed
                org = conn.execute(text(f"SELECT org_id FROM {column.table} WHERE {column.row_id.key} = :i"),
                                   {"i": str(row_id)}).scalar_one()
                token = encrypt_secret(value, org, column.label(row_id))
                conn.execute(text(f"UPDATE {column.table} SET {column.enc.key} = :t "
                                  f"WHERE {column.row_id.key} = :i"), {"t": token, "i": str(row_id)})
            saved.update(row=(column.name, str(row_id)), token=token, value=value, org=org,
                         label=column.label(row_id))
        return real(db, column, row_id, old, new)

    monkeypatch.setattr(rewrap_secrets, "_compare_and_set", save_first)
    code, out = _run(capsys)
    assert code == 0, out
    assert _snapshot()[saved["row"]] == saved["token"], "the rewrap wrote over a save"
    assert re.search(r"changed\s+1\b", out), out
    assert f"saved meanwhile, left as saved: {saved['row'][0]} {saved['row'][1]}" in out
    keys["use"](keys["B"])
    assert decrypt_secret(saved["token"], saved["org"], saved["label"]) == saved["value"]
    assert _run(capsys, "--check")[0] == 0


def test_the_refusals_change_nothing(make_org, keys, capsys, monkeypatch):
    _two(make_org)
    before = _snapshot()
    keys["use"](keys["A"])
    code, out = _run(capsys)
    assert code == 2 and "nothing to rotate to" in out, out
    for blank in ("", "not-a-fernet-key"):
        monkeypatch.setattr(get_settings(), "provider_key_encryption_key", blank)
        for argv in ((), ("--check",), ("--status",)):
            code, out = _run(capsys, *argv)
            assert code == 2, (blank, argv, out)
            assert "PROVIDER_KEY_ENCRYPTION_KEY" in out
    assert _snapshot() == before


def test_every_write_runs_as_the_confined_role_in_its_own_workspace(make_org, keys, capsys, monkeypatch):
    workspaces = _two(make_org)
    with engine.begin() as conn:
        forced = dict(conn.execute(text("SELECT relname, relforcerowsecurity FROM pg_class "
                                        "WHERE relname = ANY(:t)"), {"t": list(_TABLES)}).all())
        bypass = conn.execute(text("SELECT rolbypassrls OR rolsuper FROM pg_roles WHERE rolname = :r"),
                              {"r": get_settings().db_app_role}).scalar_one()
    assert forced == dict.fromkeys(_TABLES, True), forced
    assert bypass is False, "the app role bypasses RLS: this test would prove nothing"

    seen = []
    real = rewrap_secrets._compare_and_set

    def spy(db, column, row_id, old, new):
        role, scope = db.execute(text("SELECT current_user, current_setting('app.current_org', true)")).one()
        org = db.execute(text(f"SELECT org_id FROM {column.table} WHERE {column.row_id.key} = :i"),
                         {"i": str(row_id)}).scalar_one()
        seen.append((role, scope, str(org)))
        return real(db, column, row_id, old, new)

    monkeypatch.setattr(rewrap_secrets, "_compare_and_set", spy)
    keys["use"](keys["B"], keys["A"])
    assert _run(capsys)[0] == 0
    assert len(seen) == 10
    assert {role for role, _, _ in seen} == {get_settings().db_app_role}
    assert all(scope == org for _, scope, org in seen), seen
    assert {org for _, _, org in seen} == {ws["org_id"] for ws in workspaces}


def test_nothing_printed_or_logged_carries_a_key_a_plaintext_or_a_ciphertext(make_org, keys, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    workspaces = _two(make_org)
    tokens = set(_snapshot().values())
    printed = []
    printed.append(_run(capsys, "--status")[1])
    printed.append(_run(capsys, "--check")[1])
    printed.append(_run(capsys)[1])                              # the refusal: one key
    keys["use"](keys["B"], keys["A"])
    printed += [_run(capsys, "--status")[1], _run(capsys, "--check")[1], _run(capsys)[1]]
    tokens |= set(_snapshot().values())
    with engine.begin() as conn:                                 # a mismatch, for the failing path's output too
        conn.execute(text("UPDATE org_policies SET qwen_key_enc = (SELECT qwen_key_enc FROM org_policies "
                          "WHERE org_id = :a) WHERE org_id = :b"),
                     {"a": workspaces[0]["org_id"], "b": workspaces[1]["org_id"]})
    printed += [_run(capsys)[1], _run(capsys, "--check")[1]]
    keys["use"](keys["B"])
    printed += [_run(capsys, "--status")[1], _run(capsys, "--check")[1]]
    everything = "\n".join(printed) + "\n" + caplog.text
    assert "older" in everything and "mismatch" in everything, "the paths under test did not run"
    leaks = [(f"key {k}", keys[k]) for k in "ABC"] + [("a ciphertext", t) for t in sorted(tokens)]
    for n, ws in enumerate(workspaces):
        leaks += [(f"workspace {n} {k}", ws[k]) for k in ("gemini", "openai", "qwen", "sso", "webhook", "domain")]
    found = sorted({what for what, value in leaks if value in everything})
    assert not found, f"printed or logged: {found}"


# ── the --status line deploy/kek_rotate.sh parses ────────────────────────────

def test_status_prints_one_id_per_key_in_the_form_the_vm_script_parses(keys, capsys):
    keys["use"](keys["B"], keys["A"])
    code, out = _run(capsys, "--status")
    assert code == 0
    lines = out.splitlines()
    assert lines[0] == "PROVIDER_KEY_ENCRYPTION_KEY: 2 key(s), usable"
    # kek_rotate.sh: sed -n 's/^key [0-9][0-9]*: \([0-9a-f]\{16\}\).*$/\1/p'
    parsed = [m.group(1) for line in lines if (m := re.match(r"^key [0-9]+: ([0-9a-f]{16}).*$", line))]
    assert parsed == key_ids() and len(parsed) == 2
    assert lines[1].endswith(" encrypts") and not lines[2].endswith(" encrypts")


# ── the crypto_secrets units that need a real Fernet key ─────────────────────

def test_under_primary_is_true_only_for_the_first_key(keys):
    oid = uuid.uuid4()
    under_a = encrypt_secret(_secret("x"), oid, "gemini")
    assert under_primary(under_a)
    keys["use"](keys["B"], keys["A"])
    assert not under_primary(under_a), "a token under the second key counted as under the first"
    assert under_primary(encrypt_secret(_secret("x"), oid, "gemini"))
    assert not under_primary("") and not under_primary(None)
    keys["use"]()
    with pytest.raises(SecretsNotConfigured):
        under_primary(under_a)


def test_rewrap_secret_moves_an_older_token_to_the_first_key_and_keeps_its_binding(keys):
    oid = uuid.uuid4()
    value = _secret("x")
    old = encrypt_secret(value, oid, "openai")
    keys["use"](keys["B"], keys["A"])
    new = rewrap_secret(old, oid, "openai")
    assert new != old and under_primary(new)
    keys["use"](keys["B"])
    assert decrypt_secret(new, oid, "openai") == value
    with pytest.raises(SecretDecryptionError):
        decrypt_secret(new, oid, "gemini")
    with pytest.raises(SecretDecryptionError):
        decrypt_secret(new, uuid.uuid4(), "openai")


def test_rewrap_secret_refuses_a_mismatch_and_an_unreadable_token(keys):
    oid = uuid.uuid4()
    theirs = encrypt_secret(_secret("x"), uuid.uuid4(), "gemini")
    other_slot = encrypt_secret(_secret("x"), oid, "openai")
    keys["use"](keys["C"])
    unreadable = encrypt_secret(_secret("x"), oid, "gemini")
    keys["use"](keys["B"], keys["A"])
    for token in (theirs, other_slot, unreadable, "", "not-a-token"):
        with pytest.raises(SecretDecryptionError):
            rewrap_secret(token, oid, "gemini")


def test_rewrap_secret_refuses_a_token_that_would_not_open_with_the_first_key_alone(keys, monkeypatch):
    """The last check: a re-encryption the first key cannot open costs nothing (it raises; nothing is returned)."""
    from app import crypto_secrets
    oid = uuid.uuid4()
    old = encrypt_secret(_secret("x"), oid, "qwen")
    keys["use"](keys["B"], keys["A"])
    monkeypatch.setattr(crypto_secrets, "encrypt_secret",
                        lambda value, org_id, provider: old)       # what a KEK that wrote with the old key returns
    with pytest.raises(SecretDecryptionError):
        rewrap_secret(old, oid, "qwen")


# ── Rework 1 (plan section 9) ────────────────────────────────────────────────

def _row_orgs() -> dict:
    """{(column name, row id): workspace id} for every row holding a ciphertext."""
    out = {}
    with engine.begin() as conn:
        for c in rewrap_secrets.COLUMNS:
            for row_id, org in conn.execute(text(
                    f"SELECT {c.row_id.key}, org_id FROM {c.table} WHERE {c.enc.key} IS NOT NULL")):
                out[(c.name, str(row_id))] = str(org)
    return out


def test_r1_a_database_error_in_one_workspace_neither_stops_the_rewrap_nor_prints_a_ciphertext(
        make_org, keys, capsys, caplog, monkeypatch):
    """R1 · a deadlock or a dropped connection in one workspace's compare-and-set: SQLAlchemy's message carries the
    statement's parameters, the old and the new ciphertext. The run rolls that workspace back, names it and the
    exception's class only, moves the other workspace, exits 1, and a re-run finishes."""
    caplog.set_level(logging.DEBUG)
    _two(make_org)
    keys["use"](keys["B"], keys["A"])
    before, orgs = _snapshot(), _row_orgs()
    real = rewrap_secrets._compare_and_set
    state = {"org": None, "n": 0, "carried": set()}

    def deadlock_on_the_third_write(db, column, row_id, old, new):
        org = orgs[(column.name, str(row_id))]
        state["org"] = state["org"] or org
        if org == state["org"]:
            state["n"] += 1
            if state["n"] == 3:
                state["carried"] |= {old, new}
                raise OperationalError("UPDATE org_policies SET x=%(new)s WHERE x=%(old)s",
                                       {"old": old, "new": new}, Exception("deadlock detected"))
        return real(db, column, row_id, old, new)

    monkeypatch.setattr(rewrap_secrets, "_compare_and_set", deadlock_on_the_third_write)
    code, out = _run(capsys)
    assert code == 1, out
    assert state["carried"], "the forced error never ran: the test proves nothing"
    everything = out + "\n" + caplog.text
    tokens = set(before.values()) | set(_snapshot().values()) | state["carried"]
    assert not [t for t in tokens if t in everything], "a ciphertext was printed or logged"
    assert f"workspace {state['org']}" in out and "OperationalError" in out, out
    after = _snapshot()
    for row, org in orgs.items():
        if org == state["org"]:
            assert after[row] == before[row], f"{row} of the failed workspace was not rolled back"
        else:
            assert after[row] != before[row] and under_primary(after[row]), f"{row} of the other workspace did not move"

    monkeypatch.setattr(rewrap_secrets, "_compare_and_set", real)
    assert _run(capsys)[0] == 0
    assert all(under_primary(t) for t in _snapshot().values())
    assert _run(capsys, "--check")[0] == 0


def test_r1_a_database_error_in_one_workspace_neither_stops_the_check_nor_prints_a_ciphertext(
        make_org, keys, capsys, caplog, monkeypatch):
    caplog.set_level(logging.DEBUG)
    _two(make_org)
    keys["use"](keys["B"], keys["A"])
    before, orgs = _snapshot(), _row_orgs()
    real = rewrap_secrets._rows
    first = {}

    def drop_on_openai(db, column, org_id):
        first.setdefault("org", str(org_id))
        if str(org_id) == first["org"] and column.enc.key == "openai_key_enc":
            raise OperationalError("SELECT ... WHERE x=%(t)s", {"t": sorted(before.values())[0]},
                                   Exception("server closed the connection unexpectedly"))
        return real(db, column, org_id)

    monkeypatch.setattr(rewrap_secrets, "_rows", drop_on_openai)
    code, out = _run(capsys, "--check")
    assert code == 1, out
    everything = out + "\n" + caplog.text
    assert not [t for t in before.values() if t in everything], "a ciphertext was printed or logged"
    assert f"workspace {first['org']}" in out and "OperationalError" in out, out
    other = {row for row, org in orgs.items() if org != first["org"]}
    assert other <= _named(out, "older"), "the workspace after the failed one was not checked"
    assert _snapshot() == before


def test_r2_the_rewrap_leaves_updated_at_alone(make_org, keys, capsys):
    """R2 · `OrgPolicy.updated_at` has `onupdate=func.now()`; a rotation is not an edit, and the account export
    shows the column."""
    _two(make_org)

    def stamps():
        with engine.begin() as conn:
            return dict(conn.execute(text("SELECT org_id, updated_at FROM org_policies")).all())
    before, tokens = stamps(), _snapshot()
    assert len(before) == 2 and all(before.values())
    keys["use"](keys["B"], keys["A"])
    assert _run(capsys)[0] == 0
    assert _snapshot() != tokens, "nothing was rewrapped: the test proves nothing"
    assert stamps() == before, "the rewrap moved org_policies.updated_at"
