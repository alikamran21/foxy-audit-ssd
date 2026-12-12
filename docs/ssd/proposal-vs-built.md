# Proposal vs built

CY321 Secure Software System Design. Ali Kamran (2024090), Fatima Rehman (2024177).

Every claim in our proposal, checked against the code in this repository. The
code is production Foxy Audit at commit `355f9483` (SDK 1.25.0), copied
unchanged. Checked on 2026-12-13. Where a claim was also checked by running
something, the command is in `docs/ssd/test-results.md` or
`docs/ssd/demo-script.md`.

Status: **Built**, **Partly built** or **Not built**. File paths are relative to
the repository root. A name in brackets after a file is the function, class or
setting that shows it.

## 1. The claims in the proposal

| # | Proposal claim | Status | Evidence | What to know |
|---|---|---|---|---|
| 1 | "A plug-in tool … A developer adds one line of code." | Built | `sdk/src/foxy_audit/client.py` (`FoxyClient.audit`), `sdk/src/foxy_audit/__init__.py` (module-level `audit`); usage in `sdk/README.md`, section "Use". Published as `foxy-audit` 1.25.0 on PyPI (pypi.org JSON API, read 2026-12-13). | One decorator line on the function that calls the model, plus the API key in the environment. |
| 2 | "A check runs locally, on their own machine, before every AI call." | Built | `client.py` (`FoxyClient.audit` calls `policy_engine.evaluate`, the `policy.py` module, before the wrapped function). In `block` mode the model is never called: demo dry run, "[BLOCKED] the prompt never left this machine. The provider was not called". | Runs in the customer's own process. No network is needed for the check. |
| 3 | Step 1: the check "block[s] or redact[s] clearly risky input". | Built | `client.py` (`_MODES = ("observe", "block", "redact")`), `policy.py` (`evaluate`, `redact`), `pii.py` (`redact`, `detect_pii`), `rulesets/v2026_11_1.py`, `injection_model.py` (local logistic-regression classifier, weights in `injection_models/v1.py`), `response_policy.py` (`evaluate_response`). | Detects PII/PHI patterns, secrets and prompt injection. Names are found only with the optional `foxy-audit[pii]` extra (Presidio). Regex and classifier results are "measured, not guaranteed" (`sdk/README.md`, policy tags table). |
| 4 | Step 2: "only a SHA-256 hash and a customer-keyed commitment … are kept". | Built | `hashing.py` (`commitment_hex`: HMAC-SHA256 of the canonical JSON, with an optional per-event salt), `client.py` (`log_interaction` sets `commitment_alg` to `hmac-sha256`, `hmac-sha256-salted` or `sha256-legacy`). The live dry-run record had `commitment_alg: hmac-sha256`. | The key is the customer's own: `FOXY_COMMITMENT_KEY`, or a key file the SDK makes beside its spool on first start (`client.py` `_own_commitment_key`, `sidecar.py` `load_or_create_key`). Fix #460 stopped using the API key by default (`config.py`, the `#460` comment on `FoxyConfig.commitment_key`). **Narrow fallback still in the code:** if the key file can be neither read nor created, the SDK uses the API key and logs a warning; with `audit_required=True` it refuses to start instead. A client with no Foxy key sends nothing and writes plain SHA-256 (`sha256-legacy`). |
| 5 | "The raw text is discarded immediately, on the caller's own machine." / "only a cryptographic fingerprint … ever leaves that machine." | Built, with a correction | `egress.py` (`check`): before a record is spooled, every outgoing string is compared with the customer's text; a match stops the record. In the dry run the local spool held no prompt text, no SSN and no reply text (byte search, `docs/ssd/test-results.md`). | **Limited metadata also leaves**, not only fingerprints. The dry-run record held: `agent` (model name), `policy_tag`, `pii_signals` (rule names such as `ssn_pattern`), `token_count`, and `event_metadata` (`decision`, `guard_mode`, `model`, `provider`, `policy_rules`, `ruleset_version`, `ruleset_hash`, `commitment_key_id`, `egress_checked`, `blocked_reason`). Say "fingerprints plus limited metadata". The egress check is "a check, measured, not a guarantee" (`egress.py` docstring). |
| 6 | Step 3: "each fingerprint links to the one before it, so tampering with history is mathematically detectable, and provable by any third party, without trusting our database." | Built | `backend/app/chain.py` (`hash_for_row`, `compute_chain_hash`), `verifier/foxy_verify.py` (`verify_export`, a second implementation in the standard library only), `backend/app/export_bundle.py` (`build`: the export ZIP carries the verifier). Dry run on the production export of a real workspace: "[OK] chain intact - 137 rows verified from genesis"; after editing one field of row 60: "[FAIL] CHAIN BROKEN at seq 60". | The verifier needs no account and no network for the chain check. |
| 7 | Step 4: "the current chain is periodically anchored to a public blockchain, so no one, not even Foxy Audit, could quietly rewrite the record." | Partly built | `backend/app/anchor.py` (providers `stub` and `evm`), `contracts/AnchorRegistry.sol`, `verifier/foxy_verify.py` (`check_anchor_onchain`, contract, chain id and submitters pinned as `FOXY_ANCHOR_CONTRACT`, `FOXY_ANCHOR_CHAIN_ID = 11155111`, `FOXY_ANCHOR_SUBMITTERS`). Dry run with `--anchor`: "[OK] ON-CHAIN: Anchored(submitter, root) event confirmed on-chain, from the expected contract and submitter (block 11879062)". | **Testnet:** production anchors on Sepolia, not a mainnet. The code default is `anchor_provider: str = "stub"` (`backend/app/config.py`); production sets `evm` (owner's deployment notes, not in this repo). Cadence is per plan: daily on free, every 6 hours on pro, hourly on max and enterprise (owner's deployment notes). An anchor makes a rewrite **detectable after the next anchor**, not impossible (`contracts/README.md`, "Trust framing"); rows after the last anchor are protected by the chain only. Production's anchoring once stalled for a month unnoticed; a stall signal now exists (`anchor.py`, "the stall signal (#397)"). |
| 8 | "Our core offering is compliance automation and audit automation: the goal is to remove the need for an external human auditor." | Partly built | Evidence capture, chaining and anchoring run with no human step (claims 2 to 7). `docs/compliance/crosswalk.yaml`: 110 clause rows across 15 regimes, 70 `partial`, 35 `gap`, 5 `not-applicable`, 0 `met`. `docs/compliance/controls.yaml`: 22 controls. `docs/compliance/scripts/collect_evidence.py` reads the repository only. The Compliance Passport cites crosswalk rows (`backend/app/routers/passport.py`, `_cited_clauses`). | The mapping is static YAML kept by hand, and it covers **Foxy itself, not a customer's product**. Nothing is marked `met`, and there has been no legal review. It does not replace an auditor; it gives one evidence they can check. |
| 9 | "Raw content is never centralized anywhere, encrypted or not." | Built (for the SDK path) | No raw-text field in the wire record (`client.py`, `log_interaction` builds the record from commitments and metadata), the egress check (`egress.py`), and the server's optional AI judges receive "hashes and bounded metadata only" (`demo/README.md`). | Holds for records sent by the SDK. The customer's own model provider still sees the prompt: the SDK guards the call, it does not replace it. |
| 10 | The unsolved problem the proposal names: attacks that "only emerge across several turns (e.g. the Crescendo multi-turn jailbreak)". | Not built (detection) | The guard checks each prompt on its own (`policy.py`, `evaluate` takes one prompt). No multi-turn state in `sdk/src/foxy_audit/` or `backend/app/`. | `foxy attack` can **test** an app with multi-turn attack scripts (`attack/__init__.py`, `_script`: "turn N is given the earlier turns"), so a team can see whether such an attack leaks data. Nothing stops one at run time. |
| 11 | "Live demonstration of the tamper-detection mechanism available on request." | Built | `demo/offline_demo.py` (synthetic data, no network): "[PASS] tamper detected at sequence 2". The live version is `docs/ssd/demo-script.md`, steps 4 to 6. | |

The proposal's comparison table (Lakera, Protect AI, HiddenLayer, DeepintShield,
Shield, Sabbah et al.) describes other products and papers. It is not a claim
about our code, and we did not re-check it for this document.

## 2. Built beyond the proposal

| Feature | Where | What it does |
|---|---|---|
| `foxy inspect` | `sdk/src/foxy_audit/inspector/` (`foxy inspect` in `sdk/src/foxy_audit/cli.py`) | Scans a project's code and settings for AI calls that are not audited, settings that put evidence at risk, and code-security issues (Bandit, with `foxy-audit[security]`). Runs locally; only `--libraries` uses the network. Run on this repository it reported 18 findings (`docs/ssd/test-results.md`). |
| `foxy attack` | `sdk/src/foxy_audit/attack/` | Sends test attacks through the app's own AI function, with bait made for the run, and reports which attacks got the bait out, which the guard stopped and which the model refused. Sends nothing to Foxy. Asks before it runs unless `--yes`, and refuses on a machine marked live (`FOXY_LIVE`). **Not shown live in this course copy** (no target app and no model key for a real run). It is shown by its own tests: `sdk/tests/test_l86_attack_cli.py`, `test_l86_attack_judge.py`, `test_l86_attack_ledger.py`, `test_l86_attack_outcomes.py`, `test_l86_attack_report.py`, `test_l86_attack_set.py`, `test_l87_bait.py`, `test_l87_faults.py`, `test_l87_profile.py`, `test_l87_set.py`, `test_l87_turns.py`, `test_l88_actions.py`, `test_l88_aim.py`, `test_l88_cli.py`, `test_l88_page.py`, `test_l88_pdf.py`, `test_l88_rework1.py`, `test_l88_rework2.py`, `test_l88_rework3.py`, `test_l88_set.py`, `test_l88_watch.py`: 423 passed, 15 skipped, 6 deselected (they read `docs/sdk/` or `tools/`), 2026-12-13. They drive the real `foxy attack` command against small apps the tests write (`sdk/tests/l86_apps.py`, `l87_apps.py`). |
| Egress check | `sdk/src/foxy_audit/egress.py` (`check`) | Stops any outgoing record that contains customer text (claim 5). |
| Local ML injection classifier | `sdk/src/foxy_audit/injection_model.py`, `injection_models/v1.py` | A logistic-regression model that runs on top of the regex rules, on the customer's machine. Can be turned off: `FoxyClient(injection_classifier=False)`. |
| Tenant isolation | `backend/app/rls.py`, `backend/migrations/versions/0021_confined_app_role.py` | Postgres row-level security. Org-scoped transactions run as the `foxy_app` role, which has `NOBYPASSRLS`. |
| Company profile | `backend/app/company_profile.py` | A customer declares its industry, rules and regions. Every save is a new version in its own hash chain (`prev_hash`). Not anchored. |
| Compliance crosswalk | `docs/compliance/` (`crosswalk.yaml`, `controls.yaml`, `claims.yaml`, `auditor-questions.yaml`, `scripts/collect_evidence.py`) | Clause to control to evidence mapping for Foxy itself (claim 8). |
| BYOK key encryption | `backend/app/crypto_secrets.py` (`encrypt_secret`, `decrypt_secret`, `rewrap_secret`) | A customer's own model API key is stored only as a Fernet token under a rotatable deployment key. |

## 3. Gaps, stated plainly

1. **The anchor is on a testnet.** Sepolia, chain id 11155111. A testnet has no
   economic security. Foxy's own wallet pays for anchoring, and
   `anchor.py` (`_ensure_wallet_funded`) refuses to anchor when the wallet is
   below `ANCHOR_WALLET_MIN_BALANCE_WEI` (0 in the code default; production
   sets a floor).
2. **No multi-turn (Crescendo) detection.** Each prompt is checked alone
   (claim 10).
3. **Not only fingerprints leave.** Limited metadata leaves with each record
   (claim 5).
4. **The compliance mapping covers Foxy itself, not customers,** and nothing in
   it is `met` (claim 8).
5. **A narrow fallback to the API key** remains for the commitment key when the
   key file cannot be read or created (claim 4).
6. **The detectors are measured, not guaranteed.** Names need the optional
   Presidio extra. The egress check's own measurement (`egress.py` docstring):
   an excerpt of 24 characters or more was caught every time, 16 most of the
   time, 12 not at all.

## 4. Where this differs from our earlier claim check

Our earlier check ("SSD Project Plan - Foxy Audit", 2026-12-12) was made at a
later production commit, `8da799b`. Re-checked here at `355f9483`:

| Earlier statement | At `355f9483` |
|---|---|
| The verifier "has 12 test files" | 10 test files (`verifier/test_*.py`). Also 10 at `8da799b`, so 12 was a miscount. |
| `crosswalk.yaml`: "125 clause rows across 15 regimes: 70 partial, 37 gap, 1 met" | 110 rows across 15 regimes: 70 partial, 35 gap, 5 not-applicable, 0 met. The file is the same at both commits; `docs/compliance/README.md` also says 110. |
| The commitment key "no longer falls back to the API key" | True by default; a fallback remains when the key file can be neither read nor created (claim 4). |
| Anchored "hourly" | Hourly only on the max and enterprise plans; daily on free, every 6 hours on pro. |
| No multi-turn code | True for detection. `foxy attack` has multi-turn test scripts (claim 10). |
