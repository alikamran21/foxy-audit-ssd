# Foxy Audit: CY321 Secure Software System Design project

CY321 Secure Software System Design, GIKI. Instructor: Dr. Zubair Ahmad.
Team: Ali Kamran (2024090) and Fatima Rehman (2024177).

## What Foxy Audit is

Foxy Audit checks whether an AI application leaks sensitive data or is being
manipulated, and keeps cryptographic proof of each check. It does this without
seeing, storing or sending the conversation itself. A developer wraps the model
call with one decorator. A check runs on the developer's own machine before every
AI call. Only fingerprints of the interaction, plus limited metadata, leave that
machine. (From our proposal, `docs/ssd/proposal-vs-built.md` says what holds.)

## What this repository holds

This is the code production runs today, copied unchanged. Nothing was rewritten
for the course.

- **Source:** the production Foxy Audit repository at commit
  `355f9483c42311b6d0d57c29114f01d2fe4768f7`, SDK version **1.25.0** (`VERSION`,
  `sdk/pyproject.toml`).
- **Copied unchanged:** `sdk/`, `verifier/`, `contracts/`, `backend/` (all but
  one file, below), `demo/`, eight files of `docs/compliance/`, the four page
  files the backend reads when it starts (`foxy-dashboard/foxy-audit-premium.html`,
  `foxy-dashboard/login.html`, `foxy-adminpage/index.html`,
  `foxy-adminpage/login.html`), `.gitleaks.toml`, `.gitleaksignore`,
  `.gitattributes`, `SECURITY.md`, `LICENSE`, `VERSION`, `PRODUCT.md`. The git
  object hash of each one equals production's at `355f9483`.
- **Left out for security:** `backend/scripts/seed_judges.py`. It holds a shared
  password for five production evaluation accounts (Foxy register #943).
- **Changed for this repo:** `.github/workflows/ci.yml` (see "Continuous
  integration" below) and `.gitignore` (merged).
- **Not copied:** the rest of the web dashboard and admin console, the sale page,
  checkout, desktop app, end-to-end harness, dataset, deploy scripts and the
  deploy, release and docs workflows. Some kept tests read those folders; each one
  is listed with its cause in `ci/excluded-path-tests.txt` and
  `docs/ssd/test-results.md`.
- **Written for the course:** this README, `docs/ssd/`, `ci/` and `.env.example`.
- **Dead links:** `docs/compliance/README.md` is production's, unchanged. It links
  to files that are not in this course copy (for example `incident-response.md`
  and `owner-checklist-inputs.md`).

## The proposal's four steps, and the code for each

| Step (proposal "HOW") | Where it is built |
|---|---|
| 1. **Screen locally.** A check runs on the raw prompt on the developer's machine, before the model sees it, and blocks or redacts risky input. | `sdk/src/foxy_audit/client.py` (`FoxyClient.audit`, `_MODES = ("observe", "block", "redact")`), `policy.py` (`evaluate`, `redact`), `pii.py`, `rulesets/v2026_11_1.py`, `injection_model.py` (local logistic-regression classifier), `response_policy.py` (`evaluate_response`) |
| 2. **Fingerprint, don't store.** Only a SHA-256 hash and a customer-keyed commitment leave; the raw text is discarded on the caller's machine. | `sdk/src/foxy_audit/hashing.py` (`sha256_hex`, `commitment_hex`: HMAC-SHA256 with an optional per-event salt), `config.py` (`FoxyConfig.commitment_key`, fix #460: no longer falls back to the API key by default; a narrow fallback remains, see `docs/ssd/proposal-vs-built.md`, claim 4), `sidecar.py` (`load_or_create_key`), `egress.py` (`check`: a record that holds customer text is stopped, not sent) |
| 3. **Chain every event.** Each record links to the one before it, so any third party can detect tampering. | `backend/app/chain.py` (`hash_for_row`, `compute_chain_hash`), `backend/app/export_bundle.py` (`build`), `verifier/foxy_verify.py` (`verify_export`; a second, independent implementation) |
| 4. **Anchor publicly.** The chain head is periodically published to a public blockchain. | `backend/app/anchor.py` (providers `stub` and `evm`), `contracts/AnchorRegistry.sol`, `verifier/foxy_verify.py` (`check_anchor_onchain`). Production anchors on the Sepolia **testnet**. |

Built beyond the proposal: `foxy inspect` (`sdk/src/foxy_audit/inspector/`),
`foxy attack` (`sdk/src/foxy_audit/attack/`), the egress check, the local ML
injection classifier, Postgres row-level security (`backend/app/rls.py`), the
Company profile (`backend/app/company_profile.py`) and the compliance crosswalk
(`docs/compliance/`). Gaps we state plainly: the anchor is on a testnet, the guard
has no multi-turn (Crescendo) detection, and the compliance mapping covers Foxy
itself, not customers. Details: `docs/ssd/proposal-vs-built.md`.

## Course documents

| File | What it is |
|---|---|
| `docs/ssd/proposal-vs-built.md` | Each proposal claim: built, partly built or not built, with the file that shows it |
| `docs/ssd/threat-model.md` | Trust zones, data flow, STRIDE table, security requirements, design principles, residual risks |
| `docs/ssd/demo-script.md` | The live demo, step by step, with commands and expected output |
| `docs/ssd/test-results.md` | Every test suite: command, result, date, commit, and the cause of each failure |

## Install the SDK and run the tests

Python 3.13 was used. From the repository root:

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1     Linux/macOS: source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e "./sdk[security]" pytest pyyaml
python -m pip install -r backend/requirements.txt -r backend/requirements-test.txt
```

Then the suites, as CI runs them (in bash; on Windows, Git Bash).
`ci/pytest-args.sh` leaves out the tests listed in `ci/excluded-path-tests.txt`
(they read a file this repository does not hold) and `ci/changed-ci-tests.txt`
(they pin production's `ci.yml`, which this repository changes):

```bash
mapfile -t A < <(bash ci/pytest-args.sh . sdk sdk/tests);          python -m pytest sdk/tests -q "${A[@]}"
mapfile -t A < <(bash ci/pytest-args.sh . sdk sdk/tests_testbed);  python -m pytest sdk/tests_testbed -q "${A[@]}"
mapfile -t A < <(bash ci/pytest-args.sh . . verifier);             python -m pytest verifier -q "${A[@]}"
mapfile -t A < <(bash ci/pytest-args.sh . . demo);                 python -m pytest demo -q "${A[@]}"
python demo/offline_demo.py      # no-network tamper demo (synthetic data)
cd backend
mapfile -t A < <(bash ../ci/pytest-args.sh backend backend backend/tests)
python -m pytest tests --ignore=tests/integration -q "${A[@]}"
```

The backend integration tests need Postgres; `docs/ssd/test-results.md` has the
command and the results.

## Continuous integration

`.github/workflows/ci.yml` is production's workflow, changed for this repository
(its header lists every change):

- It runs on every push to `main`, on every pull request and on demand. Jobs:
  `changes`, `secret-scan` (gitleaks), `dependency-scan` (Trivy and an SBOM),
  `pip-audit`, and `sdk-and-chain` (SDK, testbed, verifier, demo and backend unit
  tests, the offline demo, a clean install).
- `backend-integration` (Postgres) runs **on demand only** (`workflow_dispatch`),
  because it is long.
- Jobs for folders this repository leaves out are removed.
- `pip-audit` is report-only, as in production. It finds **1 vulnerable package**
  (`weasyprint` 63.1) with **4 distinct advisories**; its own summary says "6 known
  vulnerabilities" because it lists two of the advisories twice.
  `docs/ssd/threat-model.md`, residual risk 10.

## Run the demo

Follow `docs/ssd/demo-script.md`. Put real keys only in a root `.env` file, which
git ignores. `.env.example` lists the names.

`demo/mock_llm.py` is **test scaffolding**: three demo test files import it
(`test_450_handoff_link.py`, `test_597_backend_url.py`, `test_offline_gate.py`). The live
demo does not use it. `demo/offline_demo.py` uses **synthetic data** and is the
backup if the network fails.

## How an auditor verifies an export offline

The auditor needs only the export file and `verifier/foxy_verify.py`, which uses
the Python standard library. No account and no trust in Foxy's servers.

```bash
python verifier/foxy_verify.py foxy-audit-logs.json
```

It recomputes every chain hash from the first row and checks the anchor receipt.
To also confirm the anchor on the public chain (needs `pip install web3`):

```bash
python verifier/foxy_verify.py foxy-audit-logs.json --anchor --rpc https://1rpc.io/sepolia
```

If any row was edited, it prints `CHAIN BROKEN at seq N` and exits 1.

## Licence

`LICENSE` is production's: "Foxy Audit — Source-Available License (open core)".
`sdk/` is MIT (`sdk/LICENSE`). `verifier/` is proprietary with an explicit use
grant (`verifier/LICENSE`). The rest is proprietary and source-available.
