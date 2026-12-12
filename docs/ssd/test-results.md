# Test results

CY321 Secure Software System Design. Ali Kamran (2024090), Fatima Rehman (2024177).

Every result below comes from a command run on **2026-12-13** on branch
`feat/ssd-1-assemble`. The code under test is production Foxy Audit at
`355f9483` (SDK 1.25.0), copied unchanged, with two differences:
`backend/scripts/seed_judges.py` is left out (it holds a shared password), and
the four page files the backend reads when it starts are copied in
(`foxy-dashboard/foxy-audit-premium.html`, `foxy-dashboard/login.html`,
`foxy-adminpage/index.html`, `foxy-adminpage/login.html`).

**Two machines:**
- **Windows 11**, Python 3.13.5, pytest 9.1.1, one virtualenv (`.venv`, ignored by
  git) built with `pip install -e "./sdk[security]" pytest pyyaml` and
  `pip install -r backend/requirements.txt -r backend/requirements-test.txt`.
  Docker 28.4.0 for Postgres.
- **Linux**, a `python:3.13` container (Python 3.13.18), running the
  `sdk-and-chain` job of `.github/workflows/ci.yml` step by step: each step's own
  `run:` script, in its own working directory, on a fresh `--depth 1` clone of the
  branch. That job installs the newest pytest, which was 9.2.0. This is how we
  checked CI without pushing; GitHub has not run it.

## 1. How CI runs (amendments A3 and A4)

`.github/workflows/ci.yml` runs on every push to `main`, on every pull request and
on demand (`workflow_dispatch`). The jobs `changes`, `secret-scan`,
`dependency-scan`, `pip-audit` and `sdk-and-chain` run on all three.
**`backend-integration` runs on `workflow_dispatch` only**, because it is long.

Every pytest step leaves out two lists of tests, through `ci/pytest-args.sh`:

- **`ci/excluded-path-tests.txt`: 200 entries.** Tests that fail only because
  they read a file this repository does not hold. Each was traced to the missing
  path: a `FileNotFoundError` naming it, or an assertion that names it.
- **`ci/changed-ci-tests.txt`: 14 entries.** These are **not** missing-path
  failures. They are guard tests in `backend/tests/test_ci_triggers.py` that pin
  production's own `ci.yml`, which this repository changes on purpose (section 3
  below).

An entry is a pytest node ID. Where every parameter of a test fails for the same
reason, the entry names the whole test function, because pytest 9.1.1 and 9.2.0
name long string parameters differently. One entry, `ignore:
backend/tests/test_dataset_readme_counts.py`, ignores a file that fails at
collection. Each entry was checked to match a collected test exactly and to be
the prefix of no other test, so no passing test is left out by accident.

### Entries per cause

| Cause (the missing path) | Entries |
|---|---|
| `deploy/`: production's deploy scripts, compose files, runbooks, nginx and Caddy configs | 95 |
| `docs/` beyond the eight compliance files kept here (`docs/sdk/`, `docs/known-issues.md`, the left-out `docs/compliance/` files, `docs/compliance/evidence/`) | 44 |
| `.github/workflows/deploy.yml`, `docs.yml`, `release.yml` | 26 |
| `foxy-sale-page/` and `tests/sale_page/` | 12 |
| `dataset/` | 5 |
| `tools/` | 4 |
| `desktop/` | 3 |
| `e2e/` | 3 |
| `CLAUDE.md` | 3 |
| `backend/scripts/seed_judges.py` (left out by A1) | 3 |
| `foxy-dashboard/` and `foxy-adminpage/` guard test files (beyond the four page files) | 2 |
| **Total** | **200** |

By suite: SDK 46 entries (59 tests), demo 2, backend unit 114 node IDs plus
the one ignored file, backend integration 37.

## 2. Results with the lists, as CI runs them

| Suite | Windows | Linux (CI job's own steps) |
|---|---|---|
| SDK (`sdk/tests`) | 6014 passed, 0 failed, 54 skipped, 59 deselected | 6011 passed, 0 failed, 57 skipped, 59 deselected |
| Compliance testbed (`sdk/tests_testbed`) | 511 passed, 0 failed | 506 passed, 0 failed, 5 skipped |
| Verifier | 261 passed, 0 failed | 261 passed, 0 failed |
| Demo | 25 passed, 0 failed, 2 deselected | 25 passed, 0 failed, 2 deselected |
| Backend unit (`backend/tests`, no database) | 1114 passed, 0 failed, 4 skipped, 166 deselected | 1114 passed, 0 failed, 4 skipped, 166 deselected |
| Backend integration (Postgres) | 3531 passed, 0 failed, 0 errors, 21 skipped, 39 deselected (3591 tests) | not run on Linux |

The commands are the CI steps: for example
`mapfile -t ARGS < <(bash ci/pytest-args.sh . sdk sdk/tests); pytest sdk/tests -q "${ARGS[@]}"`,
and in `backend/`
`mapfile -t ARGS < <(bash ../ci/pytest-args.sh backend backend backend/tests); python -m pytest tests --ignore=tests/integration -q "${ARGS[@]}"`.

The other `sdk-and-chain` steps on Linux: testbed probe scoreboards, piped
testbed REPL, offline tamper demo and clean-venv install all exited 0
(all 10 `run:` steps of the job exited 0, at commit `e07e008`). On Windows: the offline demo printed `[PASS] chain verified: 3
rows`, `[PASS] customer commitments verified: 3`, `[PASS] offline receipt matches
chain head`, `[PASS] tamper detected at sequence 2`; the scoreboards printed
healthcare `caught 9/9 | missed 0`, `answered 6/6 | over-blocked 0` (block and
redact), finance and legal `caught 5/5 | missed 0`.

**Skipped tests.** Windows SDK: 33 for platform reasons (no `fork`, no
`AF_UNIX`, POSIX file modes, symbolic links, no `chown`/`chflags`/xattr) and 21
that read `tools/` or `docs/sdk/` and say so ("which the sdist does not carry").
Windows backend unit: 2 need production's nginx image, which this repository's CI
no longer pulls, and 2 need a `foxy-extras` checkout beside this one. Linux skips
a different, smaller set of platform tests.

**Found only on Linux.** `backend/tests/test_kek_rotate_script.py::test_the_files_it_writes_are_0600_and_its_directories_0700`
skips on Windows ("file modes are not POSIX here") and, on Linux, fails reading
`deploy/kek_rotate.sh`. It is on the list under `deploy/`. The first Linux run
also showed three SDK entries whose parameter names differ in pytest 9.2.0; they
are now listed by test function.

## 3. The 14 tests that pin production's `ci.yml`

All in `backend/tests/test_ci_triggers.py`. They read `ci.yml`, which is here,
and fail because this repository changed it:

| Why it fails | Tests |
|---|---|
| Jobs and steps for left-out folders were removed | `test_every_guard_suite_runs_in_exactly_one_guard_job`, `test_every_job_has_a_timeout_above_its_run_and_under_an_hour`, `test_the_guard_jobs_run_off_push_with_no_path_gate` (its `[sale-page-guards]` case; its `[sdk-and-chain]` case fails for the trigger change), `test_the_sale_page_job_installs_what_the_sale_page_suite_imports`, `test_the_two_test_jobs_install_the_security_add_on_and_the_clean_install_stays_plain`, `test_each_guard_job_has_the_cap_the_header_states` (its `[sale-page-guards]` case; its `[sdk-and-chain]` case fails for the header change) |
| Production's header notes on its CI-minutes plan were removed | `test_the_header_states_the_measured_facts`, `test_the_header_marks_its_superseded_lines` |
| The triggers changed (amendment A4) | `test_push_ignores_docs_and_markdown_and_keeps_the_original_two`, `test_the_monthly_run_and_the_dispatch_exist`, `test_the_expensive_jobs_are_off_push_and_on_everything_else`, `test_the_gated_jobs_wait_on_the_path_gate`, `test_the_gate_is_off_push_because_nothing_reads_it_there`, `test_a_push_runs_exactly_the_four_push_jobs` |

## 4. Without the lists

Run without the lists, the failures are exactly the listed tests:

| Suite | Failures without the lists | All traced to |
|---|---|---|
| SDK | 59 failed | missing files (`docs/sdk/`, `docs/known-issues.md`, `tools/`, `CLAUDE.md`, `foxy-sale-page/`; `dataset/` and `desktop/` named in assertions) |
| Demo | 2 failed | `e2e/run_e2e.py` |
| Backend unit (with `--continue-on-collection-errors`) | 102 failed, 64 errors (one at collection); plus 1 more on Linux | 150 missing files or assertions naming them, 16 changed `ci.yml` |
| Backend integration | see section 5 | missing files |

Without `--continue-on-collection-errors`, the backend unit step stops at
`tests/test_dataset_readme_counts.py` (it reads `dataset/` when it loads); that
is why the list ignores the file.

## 5. Backend integration (Postgres)

Postgres was `postgres:16` with `TZ=America/Los_Angeles`, as in CI (server
offset checked: `-08:00:00`). The suite was split into four groups of files,
each against its own database, so that it finishes in under an hour:

```bash
cd backend
mapfile -t ARGS < <(bash ../ci/pytest-args.sh backend backend backend/tests/integration)
DATABASE_URL=postgresql+psycopg://foxy:foxy@localhost:<port>/foxy_pytest \
API_KEY_PEPPER=testpepper SESSION_SECRET=test-session-secret \
python -m pytest <a quarter of tests/integration/test_*.py> -q "${ARGS[@]}"
```

| Run | Result |
|---|---|
| Round 1, commit `a77e868`, as copied | none ran: the conftest imports `app.main`, which could not find `foxy-dashboard/foxy-audit-premium.html` |
| Round 1, commit `a77e868`, full run, with the four page files supplied from outside the repository (`FOXY_DASHBOARD_HTML`, `FOXY_ADMIN_HTML`) | 3591 tests: 3513 passed, 51 failed, 6 errors, 21 skipped. All 57 failures and errors read a missing file. |
| After A1 and A2 (page files in the repository, `seed_judges.py` out), no lists: a rerun of the 10 files that held the 57, plus the 10 other files that read `ci.yml`, the page files or `seed_judges.py` | 346 tests: 306 passed, 39 failed, 1 skipped. The 19 failures that read the page files now pass; `test_580_key_writers.py` fails once more because it needs `seed_judges.py`. All 39 read a missing file (`deploy/`, `desktop/`, `e2e/`, `docs/compliance/evidence/`, `seed_judges.py`). |
| Full run with the lists, as the CI step runs it (lists of commit `8bff8b5`; the later regrouping of entries leaves out the same tests) | **3591 tests: 3531 passed, 0 failed, 0 errors, 21 skipped, 39 deselected.** The four groups took 44 to 51 minutes each. |

`backend/app/main.py` now imports from `backend/` with no override:
`python -c "import app.main"` printed `import app.main OK` with the dashboard and
admin pages found at `foxy-dashboard/foxy-audit-premium.html` and
`foxy-adminpage/index.html`.

**Integration skips (21):** 13 migration tests written for an earlier schema
("lane database is at 0103; this file needs 0094"); 3 need WeasyPrint's native
GTK libraries, which this Windows machine does not load; 5 are opt-in live probes
(real Gemini and OpenAI judges, live-chain anchoring).

## 6. Other checks

| Check | Command | Result |
|---|---|---|
| `pip-audit` (CI job, report-only) | `python -m pip_audit --desc` | 1 vulnerable package, `weasyprint` 63.1, with 4 distinct advisories (PYSEC-2026-2034, -3412, -3940, -4311). pip-audit's own summary says "Found 6 known vulnerabilities in 1 package": it lists PYSEC-2026-2034 and -3412 twice each, with the same aliases. `docs/ssd/threat-model.md`, residual risk 10. |
| `foxy inspect` | `foxy inspect .` | Exit 0. `scanned : 791 Python files, 1 AI call, 326 audited functions`; `18 findings: 6 high, 6 medium, 6 low`. |

## 7. Secret scanning (gitleaks 8.18.4)

| Command | Result |
|---|---|
| `gitleaks detect --source . --log-opts="main..HEAD" --redact --config .gitleaks.toml` (every commit on this branch) | `no leaks found` |
| `gitleaks detect --source . --log-opts="565e697^..HEAD" --redact --config .gitleaks.toml` (the commits of rework round 1) | `no leaks found` |
| `gitleaks detect --no-git --source <dir> --redact --config .gitleaks.toml` on a clean `git archive HEAD` extract (tracked files only) | `no leaks found` |

Earlier, before amendment A1, the `--no-git` scan found one secret, in
`backend/scripts/seed_judges.py`.

`backend/scripts/seed_judges.py` held a shared password for five production
evaluation accounts (Foxy register #943). Production's `.gitleaks.toml`
allowlists that file by a path pattern that does not match Windows paths, so a
file scan on Windows reported it. The file is now left out of this repository
(amendment A1). It remains in this branch's history, which is never pushed; MAIN
squash-merges, so `main` never holds it.

## 8. The live demo dry run

Commands and output are in `docs/ssd/demo-script.md`. In short: the guard
blocked and redacted a made-up SSN before a real Gemini call; the production
export of a real workspace (137 rows) verified offline and on-chain (Sepolia
block 11879062); an edit to row 60 was reported as `CHAIN BROKEN at seq 60`.
The step that writes a new event to the production ledger was refused with
`402 subscription_inactive`; the event stayed in the local spool, and a search of
the spool file found no prompt text, SSN, reply text or API key. `foxy attack`
is not a live step (no target app and no owner key for a real run); its 21 test
files passed (`docs/ssd/proposal-vs-built.md`, section 2).
