"""Shared by the cut-over proofs: production's code at 8e6a083, read from vendored copies, never imported as `app`.

Production (foxyaudit.tech) runs `8e6a083` with SDK 1.11.0 clients, chain V4 and Alembic head 0067. The cut-over brings
this tree to it, and three things must hold across that step (foxy-extras/done/cutover-prep.md, batch B):

  * test_sdk_1_11_0_wire.py: what the 1.11.0 client really sends is accepted here;
  * test_prod_verifier_skew.py: production's verifier reads this tree's exports as it should;
  * test_rollback_to_8e6a083_schema.py: production's code still finds its tables and can still write, if the
    cut-over is rolled back to the old code on the migrated database.

What lives in fixtures/, and why each is pinned by sha256:

  * prod_8e6a083_foxy_verify.py: `8e6a083:verifier/foxy_verify.py`, the verifier production serves and customers
    already hold. Never edited and never DRY'd with verifier/foxy_verify.py: it is the old reader, kept as it was.
  * prod_8e6a083_models.py: `8e6a083:backend/app/models.py`. Read with `ast`, never imported: importing it would
    bind production's tables onto this tree's metadata.
  * sdk_1_11_0_requests.json: the requests the 1.11.0 client made, and sdk_1_11_0_capture.py, the script that
    captured them. The JSON's `provenance` block says how.

`.gitattributes` keeps the two vendored files LF on every checkout, so their sha256 is the same on Windows and Linux.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import pathlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache

from sqlalchemy import text

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"
REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]

PROD_VERIFIER = FIXTURES / "prod_8e6a083_foxy_verify.py"
PROD_VERIFIER_SHA256 = "ff090fe40bd381987913e41877ae5601f395fb4b2d854021640096156c385480"
PROD_MODELS = FIXTURES / "prod_8e6a083_models.py"
PROD_MODELS_SHA256 = "74173afde6838ddbfd61a2f2ab4f7311671896c250d4300afda7b1ca9f32264a"
SDK_REQUESTS = FIXTURES / "sdk_1_11_0_requests.json"
NEW_VERIFIER = REPO_ROOT / "verifier" / "foxy_verify.py"

#: The marker the capture wrote in place of the API key in every Authorization header.
KEY_MARKER = "<api_key>"

#: 1.11.0's own vocabulary for `sdk_enforcement` (`org_policy.SDK_MODES` at 804f4f25). Any other value it reads it
#: logs and ignores, so a value outside this set would silently switch a 1.11.0 client's org policy off.
SDK_1_11_0_MODES = ("observe", "redact", "block")


def sha256_of(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_verifier(path: pathlib.Path, name: str):
    """Load a verifier script by path, as a customer runs it: no `app` import anywhere near the recompute."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def prod_verifier():
    return load_verifier(PROD_VERIFIER, "foxy_verify_prod_8e6a083")


def new_verifier():
    return load_verifier(NEW_VERIFIER, "foxy_verify_this_tree")


# ── production's models, by AST ────────────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class OldColumn:
    """One `mapped_column` of production's models, as the ORM would see it."""
    attr: str
    name: str
    primary_key: bool
    nullable: bool
    default: ast.expr | None          # the `default=` expression, if any (a Python-side default)
    server_default: bool
    is_json: bool
    type_name: str
    length: int | None                # String(n)'s n


def _kw(call: ast.Call, name: str):
    return next((k.value for k in call.keywords if k.arg == name), None)


def _const(node, default=None):
    return node.value if isinstance(node, ast.Constant) else default


def _type_of(call: ast.Call) -> tuple[str, int | None]:
    for arg in call.args:
        if isinstance(arg, ast.Constant):
            continue
        if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name) and arg.func.id == "ForeignKey":
            continue
        if isinstance(arg, ast.Name):
            return arg.id, None
        if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name):
            length = _const(arg.args[0]) if arg.args and isinstance(_const(arg.args[0]), int) else None
            return arg.func.id, length
    return "", None


def _optional(annotation: ast.expr) -> bool:
    """`Mapped[X | None]` (or Optional[X]) declares a nullable column when `nullable=` is not given."""
    inner = annotation.slice if isinstance(annotation, ast.Subscript) else annotation
    src = ast.unparse(inner)
    return "None" in src or src.startswith("Optional")


@lru_cache(maxsize=1)
def prod_tables() -> dict[str, dict[str, OldColumn]]:
    """{table: {column name: OldColumn}} for every class with a `__tablename__` in production's models."""
    tree = ast.parse(PROD_MODELS.read_text(encoding="utf-8"), filename=str(PROD_MODELS))
    tables: dict[str, dict[str, OldColumn]] = {}
    for cls in (n for n in tree.body if isinstance(n, ast.ClassDef)):
        tablename = None
        columns: dict[str, OldColumn] = {}
        for stmt in cls.body:
            if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name) and stmt.targets[0].id == "__tablename__"):
                tablename = _const(stmt.value)
            if not (isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
                    and isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Name)
                    and stmt.value.func.id == "mapped_column"):
                continue
            call = stmt.value
            name = next((a.value for a in call.args if isinstance(a, ast.Constant) and isinstance(a.value, str)),
                        stmt.target.id)
            primary_key = bool(_const(_kw(call, "primary_key"), False))
            explicit = _kw(call, "nullable")
            nullable = (bool(_const(explicit)) if explicit is not None
                        else (not primary_key and _optional(stmt.annotation)))
            type_name, length = _type_of(call)
            columns[name] = OldColumn(
                attr=stmt.target.id, name=name, primary_key=primary_key, nullable=nullable,
                default=_kw(call, "default"), server_default=_kw(call, "server_default") is not None,
                is_json=type_name in ("JSONB", "JSON"), type_name=type_name, length=length)
        if tablename:
            tables[tablename] = columns
    return tables


def _python_default(column: OldColumn):
    """Evaluate a `default=` the way the ORM would at insert time. Only the shapes production uses on the tables
    these proofs write; anything else fails loudly rather than being guessed."""
    node = column.default
    if isinstance(node, ast.Constant):
        return node.value
    if ast.unparse(node) == "uuid.uuid4":
        return uuid.uuid4()
    raise AssertionError(f"{column.name}: no rule for the default {ast.unparse(node)!r}")


def old_orm_insert(table: str, given: dict) -> dict:
    """The column -> value set production's ORM puts in an INSERT for `Model(**given)`, by SQLAlchemy 2.0's rule
    (orm.persistence._collect_insert_commands and Mapper._insert_cols_as_none):

      * a value given and not None is sent;
      * None given on a JSON column is sent, and the JSON type stores it as JSON `null` (none_as_null is False);
      * None given, or nothing given, on any other column: its Python `default=` if it has one, else nothing if it
        has a `server_default` (the database fills it), else an explicit NULL;
      * nothing given on a JSON column with no default: left out.

    So a column this tree added is never in the statement, and a NOT NULL one with no default would fail it."""
    columns = {c.attr: c for c in prod_tables()[table].values()}
    unknown = set(given) - set(columns)
    assert not unknown, f"{table}: production's model has no {sorted(unknown)}"
    out: dict = {}
    for attr, col in columns.items():
        value = given.get(attr)
        if attr in given and (value is not None or col.is_json):
            out[col.name] = value
        elif col.default is not None:
            out[col.name] = _python_default(col)
        elif col.server_default or col.is_json:
            continue
        else:
            out[col.name] = None
    return out


def insert_sql(table: str, values: dict) -> tuple[str, dict]:
    """A plain INSERT for `values`, JSON columns cast from their serialised text as the JSON type binds them."""
    cols = prod_tables()[table]
    names, binds, params = [], [], {}
    for i, (name, value) in enumerate(values.items()):
        names.append(f'"{name}"')
        if cols[name].is_json:
            binds.append(f"CAST(:p{i} AS jsonb)")
            params[f"p{i}"] = json.dumps(value)
        else:
            binds.append(f":p{i}")
            params[f"p{i}"] = str(value) if isinstance(value, uuid.UUID) else value
    return f'INSERT INTO "{table}" ({", ".join(names)}) VALUES ({", ".join(binds)})', params


def select_all_sql(table: str) -> str:
    """What `select(Model)` or `db.get(Model, ...)` in production names: every column it maps, nothing newer."""
    return f'SELECT {", ".join(chr(34) + c + chr(34) for c in prod_tables()[table])} FROM "{table}"'


# ── a workspace and key made the way production made them ─────────────────────────────────────────────────────

def org_like_production(name: str = "Evaluator workspace", approval_status: str | None = None,
                        access: str | None = None) -> dict:
    """An org and API key as production's signup (billing.signup at 8e6a083) left them, then migrated to head.

    ⚠ The row exactly as production left it, by default: no approval, so pre-paddle P2 refuses its ingest 402
    (pre-paddle-B rework 1; it used to carry an open-ended staff grant no production path writes). A test that
    replays production's evaluators asks for what their workspaces really had, `access="evaluation"`, a live
    offer; `access_grants.py` lists the grants.

    The key is `"foxy_sk_" + secrets.token_hex(24)` (production's `_generate_api_key`). The org keeps the legacy
    plain sha256 in `organizations.api_key_hash`; the `api_keys` row holds HMAC-SHA-256(pepper, key) with
    `status='active'`. `pepper_id` is NULL: 0082 added the column and stamped nothing, so every production key
    arrives unstamped and is stamped on its first use here."""
    from app.auth import hash_key
    from app.db import SessionLocal
    from app.models import ApiKey, Organization

    key = "foxy_sk_" + secrets.token_hex(24)
    org_id = uuid.uuid4()
    with SessionLocal() as db:
        db.add(Organization(id=org_id, name=name, api_key_hash=hashlib.sha256(key.encode()).hexdigest(),
                            approval_status=approval_status))
        db.commit()
        row = ApiKey(org_id=org_id, name="primary", key_prefix=key[:11] + chr(0x2026) + key[-4:],
                     key_hash=hash_key(key), status="active")
        db.add(row)
        db.commit()
        key_id = row.id
        assert row.pepper_id is None, "a production key arrives unstamped; this one was stamped at birth"
    from tests.integration.access_grants import grant_access
    grant_access(org_id, access)
    return {"org_id": str(org_id), "api_key": key, "api_key_id": str(key_id),
            "auth": {"Authorization": f"Bearer {key}"}}


# ── the 1.11.0 capture ─────────────────────────────────────────────────────────────────────────────────────────

@lru_cache(maxsize=1)
def sdk_1_11_0_fixture() -> dict:
    return json.loads(SDK_REQUESTS.read_text(encoding="utf-8"))


def sdk_1_11_0_posts(scenarios: tuple[str, ...] | None = None) -> list[dict]:
    """The captured batch POSTs, in the order the client made them (optionally only the named scenarios)."""
    return [r for r in sdk_1_11_0_fixture()["requests"]
            if r["method"] == "POST" and (scenarios is None or r["scenario"] in scenarios)]


def replay_headers(captured: dict, api_key: str) -> dict:
    """The captured headers with the key put back. Host, Connection and Content-Length belong to the transport."""
    out = {}
    for name, value in captured["headers"]:
        if name.lower() in ("host", "connection", "content-length"):
            continue
        out[name] = value.replace(KEY_MARKER, api_key) if name.lower() == "authorization" else value
    return out


def replay(client, captured: dict, api_key: str):
    """Send one captured request byte for byte: same path, same body bytes, same headers."""
    return client.request(captured["method"], captured["path"], content=captured["body"].encode("utf-8"),
                          headers=replay_headers(captured, api_key))


# ── production's ingest, statement by statement ────────────────────────────────────────────────────────────────

#: The keyword arguments production's `routers/logs.ingest_batch` passes to `AuditLog(...)` at 8e6a083. Everything
#: else in its INSERT follows from the model (see old_orm_insert).
PROD_INGEST_AUDITLOG_KWARGS = (
    "org_id", "seq", "event_id", "client_id", "client_seq", "event_type", "commitment_alg", "event_metadata",
    "occurred_at", "chain_version", "prompt_hash", "response_hash", "token_count", "policy_tag", "agent",
    "pii_signals", "local_verdict", "verdict_hash", "prev_hash", "chain_hash", "gemini_verdict")


def ingest_like_8e6a083(org: dict, events: list[dict], *, role: str = "foxy_app",
                        scope_org: str | None = None) -> dict:
    """Write `events` (LogIngest-shaped dicts) the way production's code does, on this tree's database.

    The statements and their order are production's: `auth.require_org` finds the key and the org as the login role,
    `auth._scope_org` sets `app.current_org` and then `SET LOCAL ROLE foxy_app`, and `routers/logs.ingest_batch`
    does the rest under that role. Every SELECT names production's columns only, every INSERT carries the columns
    production's ORM would (old_orm_insert), and rows are chained at V4, the version production writes.

    The verdict and the policy snapshot are computed with this tree's policy_engine and policy_snapshot, which keep
    production's function names and routing; production's own engine is not in this tree. The chain binds only
    their digests, so this changes no statement shape. The V4 hash is computed here and cross-checked against the
    vendored production verifier's recipe, row by row, so the two must agree on what production writes.

    `scope_org` overrides the org the transaction is scoped to (the RLS control). Returns what happened."""
    from app import policy_engine
    from app.chain import CHAIN_VERSION_VERDICT_V4, GENESIS_HASH, compute_chain_hash, verdict_hash_hex
    from app.db import engine
    from app.models import OrgPolicy
    from app.policy_snapshot import capture_policy_snapshot, judge_policy_config, policy_snapshot_hash
    from app.schemas import LogIngest

    old_fv = prod_verifier()
    from app.auth import hash_key

    report: dict = {"policy_inserted": False, "rows": []}
    now = datetime.now(timezone.utc)
    with engine.connect() as conn, conn.begin():
        # auth.require_org, as the login role
        key_row = conn.execute(text(select_all_sql("api_keys") + " WHERE key_hash = :h AND status = 'active'"),
                               {"h": hash_key(org["api_key"])}).mappings().one()
        conn.execute(text(select_all_sql("organizations") + " WHERE id = :id"), {"id": key_row["org_id"]}).one()
        # auth._scope_org: the GUC first, then the role
        conn.execute(text("SELECT set_config('app.current_org', :oid, true)"),
                     {"oid": scope_org or org["org_id"]})
        assert role.replace("_", "").isalnum(), role
        conn.execute(text(f'SET LOCAL ROLE "{role}"'))
        report["current_user"] = conn.execute(text("SELECT current_user")).scalar_one()

        org_id = key_row["org_id"]
        conn.execute(text(
            "INSERT INTO org_sequences(org_id, next_seq) "
            "SELECT :org_id, COALESCE(MAX(seq) + 1, 1) FROM audit_logs WHERE org_id = :org_id "
            "ON CONFLICT (org_id) DO NOTHING"), {"org_id": org_id})
        # the key's usage stamp, flushed by the next ORM query: after the role switch
        conn.execute(text('UPDATE "api_keys" SET "last_used_at" = :now WHERE "id" = :id'),
                     {"now": now, "id": key_row["id"]})
        next_seq = conn.execute(text(select_all_sql("org_sequences") + " WHERE org_id = :o FOR UPDATE"),
                                {"o": org_id}).mappings().one()["next_seq"]
        items = [LogIngest.model_validate(e) for e in events]
        for item in items:
            if item.event_id:
                assert conn.execute(text(select_all_sql("audit_logs") + " WHERE org_id = :o AND event_id = :e"),
                                    {"o": org_id, "e": item.event_id}).first() is None, "a resend: not this helper's"
        # the credit check's read, which production makes when the workspace has a quota
        conn.execute(text("SELECT count(*) FROM audit_logs WHERE org_id = :o AND created_at >= :m"),
                     {"o": org_id, "m": now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)})
        policy = conn.execute(text(select_all_sql("org_policies") + " WHERE org_id = :o"),
                              {"o": org_id}).mappings().first()
        if policy is None:
            conn.execute(*_bound(insert_sql("org_policies", old_orm_insert("org_policies", {"org_id": org_id}))))
            report["policy_inserted"] = True
            policy = conn.execute(text(select_all_sql("org_policies") + " WHERE org_id = :o"),
                                  {"o": org_id}).mappings().one()
        snapshot = capture_policy_snapshot(OrgPolicy(**{k: v for k, v in policy.items()
                                                        if k in OrgPolicy.__table__.columns}))
        snapshot_hash = policy_snapshot_hash(snapshot)
        policy_config = judge_policy_config(snapshot)
        tail = conn.execute(text("SELECT seq, chain_hash FROM audit_logs WHERE org_id = :o "
                                 "ORDER BY seq DESC LIMIT 1 FOR UPDATE"), {"o": org_id}).first()
        prev_hash = tail.chain_hash if tail else GENESIS_HASH
        client_last: dict[str, int] = {}
        for item in items:
            seq = int(next_seq)
            next_seq = seq + 1
            metadata = dict(item.event_metadata or {})
            metadata["policy_snapshot"] = snapshot
            metadata["policy_snapshot_hash"] = snapshot_hash
            if item.client_id and item.client_seq is not None:
                if item.client_id not in client_last:
                    client_last[item.client_id] = conn.execute(text(
                        "SELECT max(client_seq) FROM audit_logs WHERE org_id = :o AND client_id = :c"),
                        {"o": org_id, "c": item.client_id}).scalar() or 0
                if item.client_seq != client_last[item.client_id] + 1:
                    metadata["client_seq_gap"] = {"expected": client_last[item.client_id] + 1,
                                                  "received": item.client_seq}
                client_last[item.client_id] = item.client_seq
            meta = {"prompt_hash": item.prompt_hash, "response_hash": item.response_hash,
                    "token_count": item.token_count, "policy_tag": item.policy_tag,
                    "pii_signals": item.pii_signals, "event_id": str(item.event_id) if item.event_id else None,
                    "event_type": item.event_type, "commitment_alg": item.commitment_alg,
                    "event_metadata": metadata or None}
            verdict = (policy_engine.evaluate_enforcement(meta)
                       if item.event_type in policy_engine.ENFORCEMENT_EVENT_TYPES
                       else policy_engine.evaluate(meta, policy_config)).model_dump()
            vhash = verdict_hash_hex(verdict)
            fields = dict(org_id=org_id, prompt_hash=item.prompt_hash, response_hash=item.response_hash,
                          token_count=item.token_count, policy_tag=item.policy_tag, seq=seq, prev_hash=prev_hash,
                          agent=item.agent, chain_version=CHAIN_VERSION_VERDICT_V4, event_id=item.event_id,
                          client_id=item.client_id, client_seq=item.client_seq, event_type=item.event_type,
                          commitment_alg=item.commitment_alg, event_metadata=metadata or None,
                          pii_signals=item.pii_signals, occurred_at=item.occurred_at, verdict_hash=vhash)
            chain_hash = compute_chain_hash(**fields)
            # Production's recipe, from production's own verifier, fed what an export carries: text, not objects.
            exported = json.loads(json.dumps(
                {**fields, "occurred_at": item.occurred_at.isoformat() if item.occurred_at else None},
                default=str))
            assert old_fv.compute_chain_hash(**exported) == chain_hash, (
                "this tree's V4 recipe and production's verifier disagree on a row production would write")
            given = dict(org_id=org_id, seq=seq, event_id=item.event_id, client_id=item.client_id,
                         client_seq=item.client_seq, event_type=item.event_type,
                         commitment_alg=item.commitment_alg, event_metadata=metadata or None,
                         occurred_at=item.occurred_at, chain_version=CHAIN_VERSION_VERDICT_V4,
                         prompt_hash=item.prompt_hash, response_hash=item.response_hash,
                         token_count=item.token_count, policy_tag=item.policy_tag, agent=item.agent,
                         pii_signals=item.pii_signals, local_verdict=verdict, verdict_hash=vhash,
                         prev_hash=prev_hash, chain_hash=chain_hash, gemini_verdict=None)
            assert tuple(given) == PROD_INGEST_AUDITLOG_KWARGS
            values = old_orm_insert("audit_logs", given)
            conn.execute(*_bound(insert_sql("audit_logs", values)))
            report["rows"].append({"seq": seq, "chain_hash": chain_hash, "columns": sorted(values)})
            prev_hash = chain_hash
        conn.execute(text('UPDATE "org_sequences" SET "next_seq" = :n WHERE "org_id" = :o'),
                     {"n": next_seq, "o": org_id})
    return report


def _bound(sql_and_params: tuple[str, dict]):
    sql, params = sql_and_params
    return text(sql), params
