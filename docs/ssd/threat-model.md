# Threat model

CY321 Secure Software System Design. Ali Kamran (2024090), Fatima Rehman (2024177).

The system modelled is the code in this repository: production Foxy Audit at
commit `355f9483` (SDK 1.25.0). File paths are relative to the repository root. A
name in brackets is the function, class or setting that shows it. Written
2026-12-13.

## 1. What we protect

| Asset | Why it matters | Where it lives |
|---|---|---|
| A1. The customer's prompts and AI responses | The regulated data itself (health, financial, legal) | Customer machine only |
| A2. The commitment key | Without it no one can test guesses against a commitment; with it the customer can prove which text a row came from | Customer machine: `FOXY_COMMITMENT_KEY` or the key file beside the spool (`sdk/src/foxy_audit/sidecar.py`, `load_or_create_key`) |
| A3. The workspace API key | Writes events and reads the workspace's export | Customer environment; the server keeps only `HMAC(pepper, key)` (`backend/app/auth.py`, `hash_key`) |
| A4. The ledger (hash chain of event records) | The evidence. Its value is that tampering is detectable | Foxy server, Postgres (`backend/app/chain.py`) |
| A5. Anchor receipts and the anchoring wallet key | Public proof of the chain head at a point in time | Sepolia testnet; the wallet key on the server |
| A6. Customer-supplied model keys (BYOK) and the key that encrypts them (KEK) | Live billing credentials of customers | Foxy server (`backend/app/crypto_secrets.py`) |
| A7. Staff and customer sessions and roles | Control of workspaces and of the platform | Foxy server (`backend/app/auth.py`) |

## 2. Trust zones and data flow

There are three trust zones. Two outside parties sit between them: the
customer's model provider and the public blockchain.

```
 ZONE 1: CUSTOMER MACHINE            ZONE 2: FOXY SERVER                ZONE 3: AUDITOR
 (trusted by the customer)           (not trusted for content)          (trusts only maths + public chain)
 ┌──────────────────────────┐        ┌───────────────────────────┐      ┌──────────────────────────┐
 │ App code                 │        │ FastAPI backend           │      │ Export (JSON or ZIP)     │
 │  └ @foxy.audit (SDK)     │  F4    │  auth: Bearer key, RLS    │  F7  │ verifier/foxy_verify.py  │
 │     guard: policy, PII,  │──B1──▶ │  chain.py, Postgres       │─B3─▶ │  recompute chain         │
 │     classifier, egress   │ HTTPS  │  worker: judges, anchor   │      │  check anchor (pinned)   │
 │  └ spool + key file      │        └─────────────┬─────────────┘      └────────────┬─────────────┘
 │ foxy inspect / attack    │                      │ F6 B2 (head digest only)        │ F8 (read only)
 └───────────┬──────────────┘                      ▼                                 ▼
             │ F2 (customer's own call)   ┌──────────────────────────────────────────────┐
             ▼                            │ PUBLIC CHAIN: Sepolia, AnchorRegistry.sol     │
   Customer's model provider              └──────────────────────────────────────────────┘
```

| Flow | From → to | What crosses | Code |
|---|---|---|---|
| F1 | App → SDK guard (same process) | Raw prompt (A1) | `sdk/src/foxy_audit/client.py` (`FoxyClient.audit`) |
| F2 | SDK → customer's model provider | The prompt as the guard left it: blocked (not sent), redacted, or unchanged. This is the customer's own call under the customer's key; Foxy is not on it. | `client.py`, modes `observe`, `block`, `redact` |
| F3 | SDK → local spool (disk) | The event record: commitments and limited metadata, no raw text; the API key is not stored (a `key_ref` instead) | `sdk/src/foxy_audit/spool.py` (`EventSpool`, `key_ref`), `egress.py` (`check`) |
| F4 | Spool → Foxy server, `POST /v1/logs/batch` | The same record, over HTTPS, `Authorization: Bearer <API key>` | `sdk/src/foxy_audit/dispatch.py`, `backend/app/auth.py` (`resolve_org`) |
| F5 | Backend → Postgres | Chained rows, scoped by row-level security | `backend/app/chain.py`, `backend/app/rls.py` |
| F6 | Anchor worker → Sepolia | The chain head digest only | `backend/app/anchor.py`, `contracts/AnchorRegistry.sol` |
| F7 | Server → customer → auditor, `GET /v1/logs/export` | The ledger rows (hashes and metadata), the anchor receipt, optionally the verifier in a ZIP | `backend/app/routers/logs.py` (`export_logs`), `backend/app/export_bundle.py` (`build`) |
| F8 | Verifier → public RPC | Reads the anchor transaction and event | `verifier/foxy_verify.py` (`check_anchor_onchain`) |
| F9 | Worker → AI judges (Gemini, OpenAI, Qwen) | Hashes and bounded metadata only, never raw text (`demo/README.md`) | `backend/app/gemini.py`, `openai_judge.py`, `qwen_judge.py`, `judge.py` |

### Trust boundaries

- **B1, customer machine → Foxy server.** The most important one. Raw text
  stops here. Only commitments and limited metadata cross (F4). The SDK refuses
  plain `http://` to an endpoint that is not on the same machine
  (`sdk/src/foxy_audit/config.py`, `InsecureEndpointError`, #413).
- **B2, Foxy server → public chain.** Only a digest crosses. After it, Foxy
  cannot change what was published.
- **B3, Foxy server → auditor.** The auditor does not trust Foxy. The verifier
  recomputes everything from the rows and checks the anchor against values
  pinned in the verifier itself, not values taken from the export
  (`FOXY_ANCHOR_CONTRACT`, `FOXY_ANCHOR_CHAIN_ID = 11155111`,
  `FOXY_ANCHOR_SUBMITTERS`).
- Inside zone 2, **between workspaces**: Postgres row-level security
  (`backend/migrations/versions/0021_confined_app_role.py`: org-scoped
  transactions run as `foxy_app`, `NOLOGIN NOBYPASSRLS`).

## 3. STRIDE

| # | Threat | Where | Mitigation (file) | Residual risk |
|---|---|---|---|---|
| S1 | **Spoofing:** someone uses a stolen or guessed API key to write fake events or read the export | B1, F4, F7 | Keys stored only as `HMAC(pepper, key)` (`backend/app/auth.py`, `hash_key`); a rotatable pepper (`auth.py`, `current_pepper_id`, #417); rate limits on routes (`@limiter.limit`, e.g. `export_logs` 6/minute in `backend/app/routers/logs.py`); key rotation (`backend/app/routers/keys.py`) | A bearer key is a static secret: whoever holds it can write and export. Six sign-in and API-key defects (#500 to #505, filed 2026-10-14) are marked resolved in Foxy's issue register (read 2026-12-13). |
| S2 | **Spoofing:** the SDK is pointed at a fake server that collects records | F4 | `config.py` (`InsecureEndpointError`): plain HTTP off this machine is refused | An attacker who controls the customer's environment can set a fake HTTPS endpoint. It would still receive no raw text. |
| S3 | **Spoofing:** a fake anchor. Anyone can call `anchor()` on the contract | F6, F8 | The verifier accepts an anchor only from the pinned contract, chain id and submitter wallets (`verifier/foxy_verify.py`, `FOXY_ANCHOR_*`) | The pins must change in the verifier when the wallet or contract changes; an old verifier would reject new anchors. |
| T1 | **Tampering:** someone with database access edits, deletes or reorders ledger rows | Zone 2, F5 | Hash chain (`backend/app/chain.py`, `hash_for_row`, `compute_chain_hash`); independent recomputation (`verifier/foxy_verify.py`, `verify_export`); public anchor (`backend/app/anchor.py`). Shown in the demo: an edit to row 60 gives `CHAIN BROKEN at seq 60`. | Rows written after the last anchor are protected only by the chain: a full rewrite of that tail is caught only against an earlier export or receipt the customer kept. The anchor is on a testnet. |
| T2 | **Tampering:** the export is changed on its way to the auditor | B3, F7 | The verifier recomputes every row from genesis and checks the head against the anchor | The auditor must run a trusted copy of the verifier, since the ZIP that carries one comes from Foxy. The verifier is one standard-library file and can be read in full. |
| T3 | **Tampering:** the guard or ruleset on the customer's machine is changed | Zone 1 | Each record names its ruleset (`event_metadata.ruleset_version`, `ruleset_hash`); `foxy explain` replays a row against its ruleset (`sdk/src/foxy_audit/cli.py`) | The customer owns the machine. A dishonest customer can skip the SDK entirely; skipped calls leave no record. `foxy inspect` reports AI calls that no audited function wraps (finding `COV-001`). |
| R1 | **Repudiation:** a customer denies an event, or Foxy denies receiving it | F3, F4 | Each record has a client sequence number and is chained; the SDK keeps receipts (`spool.py`, table `spool_receipts`; `FoxyClient(on_event=…)`); Foxy staff actions have their own hash chain (`backend/app/admin_chain.py`); a customer account action is written in the same transaction as the change it records (`backend/app/account_audit.py`, `record_account_action`) | If the customer loses the commitment key, its commitments can no longer be tied to any text. |
| I1 | **Information disclosure:** raw prompts or responses reach Foxy | B1 | Commitments, not text (`hashing.py`, `commitment_hex`); the egress check stops a record that holds customer text (`egress.py`, `check`); no raw-text column. Shown in the dry run: no prompt, SSN or reply text in the local spool. | Limited metadata leaves (model name, rule names, token count, decision). The egress check is measured, not guaranteed: an excerpt of 24 characters or more was caught every time, 16 most of the time, 12 not at all (`egress.py` docstring). |
| I2 | **Information disclosure:** Foxy or an attacker guesses a short prompt and tests it against the stored hash | Zone 2 | HMAC-SHA256 with a key Foxy never receives (#460: `config.py`, `client.py` `_own_commitment_key`); optional per-event salt (`hashing.py`, `commitment_hex`; `sidecar.py`, `record_salt`) | If the key file can be neither read nor created, the SDK falls back to the API key (logged as a warning; refused under `audit_required=True`). |
| I3 | **Information disclosure:** one workspace reads another's rows | Zone 2 | Row-level security with `FORCE` and the confined `foxy_app` role (`0021_confined_app_role.py`, `backend/app/rls.py`); every request scoped by `resolve_org` (`auth.py`) | The app connects as a superuser and drops to `foxy_app` per transaction (`0021_confined_app_role.py` docstring); a code path that skipped the scoping would bypass RLS. |
| I4 | **Information disclosure:** customers' model keys (BYOK) are read at rest | Zone 2 | Fernet envelope under a rotatable deployment key (`backend/app/crypto_secrets.py`, `encrypt_secret`, `rewrap_secret`) | **Open, #302: the KEK shares a host with the ciphertext it protects.** Disk snapshots copy it (#308). Sealed backups, their key and the KEK share one disk (#557). Source: Foxy's issue register and deployment notes, read 2026-12-13. |
| I5 | **Information disclosure:** the API key leaks from the local spool | Zone 1 | The spool stores a `key_ref`, not the key (`spool.py`, `key_ref`; SDK 1.18.0); spool and key file are owner-only (`sidecar.py`, `_owner_only`). Dry run: the `api_key` column was empty and the raw key appeared 0 times in the spool file. | Another process running as the same user can read the commitment key file. |
| D1 | **Denial of service:** Foxy's server is down or refuses events | F4 | Durable local spool with retry (`spool.py`, `EventSpool`, `retry_delay`); a delivery problem fails no AI call (`sdk/README.md`, 1.18.0 notes). Shown in the dry run: the server answered 402, and the event stayed in the spool for later delivery. | The spool has a bound and refuses new events at it (`spool.py`, `SpoolFull`). `audit_required=True` makes calls fail instead, by the customer's choice. |
| D2 | **Denial of service:** the API is flooded | Zone 2 | Per-route rate limits (`@limiter.limit` in `backend/app/routers/`) | The reverse-proxy limits live in the deploy configuration, which this repository does not hold. |
| D3 | **Denial of service:** anchoring stops (empty wallet, RPC failure) | F6 | A stall signal from the ledger itself (`anchor.py`, "the stall signal (#397)"); a minimum wallet balance check (`_ensure_wallet_funded`) | Production's anchoring once stalled for a month before anyone noticed (`anchor.py`, #397). While stalled, new rows are unanchored. |
| E1 | **Elevation of privilege:** a workspace member acts as an admin | Zone 2 | Roles `admin` and `member` checked by `require_role` (`backend/app/auth.py`); the Company profile edit right is a separate per-member grant (`profile_editor`) | Depends on every admin route using the check. |
| E2 | **Elevation of privilege:** a staff member exceeds their role | Zone 2 | Staff ladder `viewer < operator < superadmin` (`auth.py`, `_PLATFORM_ROLES`); staff actions are hash-chained (`backend/app/admin_chain.py`) | Superadmin is all-powerful by design. |
| E3 | **Elevation through the AI:** a prompt injection makes the customer's AI leak data or act | Zone 1 | Injection rules and the local classifier block known patterns (`policy.py`, `injection_model.py`); `foxy attack` tests the app, and by default stops any action an attack triggers (`--actions stop`) | Single-turn only: no multi-turn (Crescendo) detection at run time. |

## 4. Security requirements

| ID | Requirement | Implemented in |
|---|---|---|
| SR-01 | Raw prompt and response text must not leave the customer's machine through the SDK. | `sdk/src/foxy_audit/client.py` (`log_interaction` builds the record from commitments), `egress.py` (`check`) |
| SR-02 | Commitments must be keyed with a key Foxy does not receive. | `hashing.py` (`commitment_hex`), `client.py` (`_own_commitment_key`, #460), `sidecar.py` (`load_or_create_key`) |
| SR-03 | The guard must run before the model call and be able to block or redact. | `client.py` (`FoxyClient.audit`, `_MODES`), `policy.py` (`evaluate`, `redact`) |
| SR-04 | Every stored event must be chained to the one before it. | `backend/app/chain.py` (`compute_chain_hash`) |
| SR-05 | A third party must be able to verify the chain without trusting Foxy. | `verifier/foxy_verify.py` (standard library only), `backend/app/export_bundle.py` |
| SR-06 | The chain head must be published to a public chain, and an anchor must be checked against pinned contract, chain and submitter values. | `backend/app/anchor.py`, `contracts/AnchorRegistry.sol`, `verifier/foxy_verify.py` (`check_anchor_onchain`, `FOXY_ANCHOR_*`) |
| SR-07 | A workspace must never see another workspace's rows. | `backend/migrations/versions/0021_confined_app_role.py`, `backend/app/rls.py`, `backend/app/auth.py` (`resolve_org`) |
| SR-08 | API keys must be stored only as a peppered HMAC. | `backend/app/auth.py` (`hash_key`) |
| SR-09 | The SDK must refuse plain HTTP to an endpoint off the machine. | `sdk/src/foxy_audit/config.py` (`InsecureEndpointError`) |
| SR-10 | Events must not be lost when the server cannot be reached. | `sdk/src/foxy_audit/spool.py` (`EventSpool`), `dispatch.py` |
| SR-11 | Customer model keys must be encrypted at rest, with key rotation. | `backend/app/crypto_secrets.py` |
| SR-12 | The spool and the commitment key file must be readable only by their owner, and the spool must not hold the API key. | `sidecar.py` (`_owner_only`), `spool.py` (`key_ref`) |
| SR-13 | Secrets must not be committed to the repository. | `.gitleaks.toml`, `.gitleaksignore`, `.github/workflows/ci.yml` (job `secret-scan`) |

## 5. Secure design principles in the code

| Principle | Where we use it |
|---|---|
| **Least privilege** | Org-scoped database work runs as `foxy_app`, `NOLOGIN NOBYPASSRLS` (`backend/migrations/versions/0021_confined_app_role.py`). Staff roles are a ladder (`backend/app/auth.py`, `_PLATFORM_ROLES`). The CI workflow gets `permissions: contents: read` (`.github/workflows/ci.yml`). The SDK sends Foxy only what the ledger needs (SR-01). |
| **Fail-safe defaults** | A record that may hold customer text is stopped, not sent (`egress.py`). Plain HTTP off the machine is refused (`config.py`, `InsecureEndpointError`). `FoxyClient(audit_required=True)` refuses to start rather than commit with the API key (`client.py`, `_own_commitment_key`). The backend refuses to start if a page's security policy cannot be built (`backend/app/main.py`, `_dashboard_page`: "the page is never served under a weaker policy"). The anchor provider defaults to the harmless `stub` (`backend/app/config.py`). |
| **Complete mediation** | Every API request resolves its workspace from the key or session and scopes the transaction (`auth.py`, `resolve_org`). Every call to an audited function goes through the guard (`client.py`, `FoxyClient.audit`). |
| **Defence in depth** | Detection: regex rules, then the ML classifier, then the response scan (`policy.py`, `injection_model.py`, `response_policy.py`). Integrity: the chain, then the independent verifier, then the public anchor. Isolation: the app's scoping, then row-level security. |
| **Open design** | The verifier is one readable standard-library file (`verifier/foxy_verify.py`). The SDK is MIT-licensed (`sdk/LICENSE`) so its hashing and detection can be checked. Security rests on secret keys, not on hiding the algorithm. |
| **Economy of mechanism** | The contract stores nothing; it only emits an `Anchored` event (`contracts/README.md`, `contracts/AnchorRegistry.sol`). The verifier has no third-party dependency for the chain check. |

## 6. Residual risks

These are open now. None is fixed by this course project.

1. **#302 (open):** the KEK shares a host with the BYOK ciphertext it protects;
   #308: disk snapshots copy it; #557: sealed backups, their key and the KEK
   share one disk. A full compromise of that host exposes customers' model keys.
   (Foxy's issue register, "Issues — Deploy & CI", and deployment notes, read
   2026-12-13.)
2. **Testnet anchor.** Sepolia has no economic security.
3. **Unanchored tail.** Rows after the last anchor rely on the chain alone.
4. **Metadata leaves.** Model name, rule names, token counts and decisions are
   visible to Foxy.
5. **No multi-turn detection** at run time.
6. **The SDK can be bypassed** by the customer, so the ledger shows only the
   calls the customer routed through it.
7. **Commitment-key fallback** to the API key when the key file fails.
8. **Not triaged in this repository:** `foxy inspect` on this repository
   reported 18 findings (6 high, 6 medium, 6 low; `docs/ssd/test-results.md`).
   Most hits are in test files. Hits outside tests include `SEC-006` (SQL built
   from text) in `sdk/src/foxy_audit/spool.py` and the `0021` migration, `SEC-010`
   in `backend/app/routers/passport.py`, `SEC-012` in `backend/app/file_checks.py`,
   and `COV-001` for the backend's own judge call in `backend/app/gemini.py`. We
   have not reviewed whether each is a real issue.
9. **A shared password in production code.** Production's code holds a
   hard-coded shared password for five evaluation accounts (Foxy register
   #943). The file, `backend/scripts/seed_judges.py`, is left out of this course
   copy, so the password is not in this repository.
10. **A vulnerable PDF library.** `pip-audit` finds 1 vulnerable package,
    `weasyprint` 63.1, with 4 distinct advisories (PYSEC-2026-2034, -3412, -3940,
    -4311: an SSRF-protection bypass, a CSS injection and two `url_fetcher`
    issues). Its own summary says "6 known vulnerabilities" because it lists two
    of the advisories twice. The pin `weasyprint>=62,<64` (`backend/requirements.txt`)
    keeps it below the fixed versions (68.0 and 70.0; one advisory has no fix). It
    renders the Compliance Passport PDF (`backend/app/routers/passport.py`). We
    have not assessed whether customer-controlled input reaches it. The CI job
    that finds this is report-only (`pip-audit`, `continue-on-error: true`).
