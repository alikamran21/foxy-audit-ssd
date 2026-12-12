# Foxy Audit: Backend

FastAPI service: validates interaction metadata, writes it into a tamper-evident
**sequential hash chain** in PostgreSQL (with Row-Level Security for tenant
isolation), and has a worker grade the metadata with an AI judge (Gemini, GPT-5.6
through the OpenAI Responses API, or Qwen, as each workspace chooses), falling back
to deterministic local rules.

## Endpoints

The main ones the SDK and the desktop app call. Every route is declared in
`app/routers/`; `app/main.py` says which site serves which router.

| Method | Path                   | Purpose                                                        |
|--------|------------------------|----------------------------------------------------------------|
| GET    | `/v1/health`           | Key check and chain height (the desktop app probes this)       |
| POST   | `/v1/logs/batch`       | Ingest metadata, chain it, answer 202; the worker grades later |
| GET    | `/v1/verify`           | Recompute the chain, detect tampering                          |
| POST   | `/v1/passport`         | Generate a Compliance Passport (a PDF)                         |
| POST   | `/v1/keys/rotate`      | Rotate the CALLING key (siblings keep working)                 |

How a route authenticates depends on who calls it. The SDK's routes take
`Authorization: Bearer <org_api_key>`; the dashboard's take its session cookie (the
read routes, such as `/v1/verify` and `/v1/passport`, take either); the staff
console's live on the separate admin site, `/admin/v1/*`; the public forms take
neither; and the two payment webhooks, `/v1/webhooks/stripe` and
`/v1/webhooks/paddle`, take the processor's signature.

## Run locally

```bash
cd backend
docker compose up --build -d         # Postgres 16, migrations, a seeded org, the API on :8000, the worker
docker compose logs foxy-seed        # prints FOXY_API_KEY=foxy_sk_... once
```

To run the API from a virtualenv instead, start only the database:

```bash
cd backend
cp .env.example .env                 # provider keys are optional
docker compose up -d db              # Postgres 16 on :5432
python -m venv .venv && . .venv/Scripts/activate   # (Windows: .venv\Scripts\activate)
pip install -r requirements.txt
alembic upgrade head                 # create tables + RLS policies
python scripts/seed_org.py --name "Demo Corp"      # prints FOXY_API_KEY=foxy_sk_...
uvicorn app.main:app --port 8000 --reload
```

Smoke test:

```bash
curl -i -H "Authorization: Bearer foxy_sk_..." http://127.0.0.1:8000/v1/health   # 200
curl    -H "Authorization: Bearer foxy_sk_..." http://127.0.0.1:8000/v1/verify   # {"ok":true,...}
```

## Tamper-evidence demo

```bash
# break a historical row, then re-verify
psql "postgresql://foxy:foxy@localhost:5432/foxy" \
  -c "UPDATE audit_logs SET token_count = token_count + 1 WHERE seq = 1;"
curl -H "Authorization: Bearer foxy_sk_..." http://127.0.0.1:8000/v1/verify
#   → {"ok":false,"first_broken_seq":1,...}
python scripts/verify_chain.py        # per-row PASS/FAIL table
```

## Design notes

- **Sequential hash chain, not blockchain/Merkle:** `chain.py` is the single
  source of truth for `Hn = SHA256(data_blob || H_{n-1})`, imported by both the
  ingest route and the verifier so writer and reader can never diverge.
- **Async grading:** `/v1/logs/batch` returns `202 Accepted` after the chain row
  is committed. A background worker grades the metadata and writes an immutable
  verdict event; the legacy verdict column remains as a compatibility projection.
- **Content-blind grading:** a judge receives bounded metadata only (the token
  count, the policy tag, the PII signal labels, the event type, the commitment
  algorithm, a few safe `event_metadata` fields and counts from the workspace's
  recent history; `judge.content_blind_meta` is the allowlist). It never receives
  the prompt or response text, nor their commitments. When two judges grade, a
  breach from either wins. Provider outages are explicit `unknown` results;
  deterministic local metadata rules still run and unknown is never counted as clean.
- **Policy provenance:** since chain V3, every ledger record binds a canonical hash
  of the safe policy configuration active at capture time. The worker grades
  against that snapshot, so later policy edits cannot change which rules governed a
  record.
- **RLS:** `auth.require_org` sets `app.current_org` via `set_config(..., true)`
  per transaction; the `org_isolation` policy (with `FORCE`) scopes every
  `audit_logs` query to the calling tenant.
- **Key rotation:** `POST /v1/keys/rotate` (machine Bearer auth) replaces **only
  the key that made the call**: the org's other services and environments keep
  working. Copy the new key on the spot. Burning every key in the workspace is a
  separate, deliberate act and lives behind `/v1/keys/regenerate/*`, which needs
  a dashboard admin session plus an emailed 2FA code.
- **Billing:** `POST /v1/webhooks/stripe` auto-provisions orgs on checkout
  completion and tracks subscription status changes; `POST /v1/webhooks/paddle`
  does the same for Paddle. Both record each event before acting on it, so a
  replay is a no-op.
- **Compliance Passport:** `POST /v1/passport` renders a content-blind PDF with the
  report-period chain check, SDK capture-coverage evidence, root hash, stats, and
  policy breakdown. Retain its root outside Foxy or use a confirmed public-chain
  anchor for independent historical rewrite detection.
