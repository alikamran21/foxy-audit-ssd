# Live demo script

CY321 Secure Software System Design. Ali Kamran (2024090), Fatima Rehman (2024177).

The demo shows the proposal's four steps on the code in this repository
(production Foxy Audit, commit `355f9483`, SDK 1.25.0). Commands are for
Windows PowerShell, run from the repository root. The "Expected" lines are copied
from the dry run on 2026-12-13, except where a step says it was not run.

## Before the demo (owner)

**Blocker found in the dry run:** the demo workspace's API key gets
`402 subscription_inactive` ("Your subscription is not active. Update billing to
continue capturing events.") from `https://app.foxyaudit.tech`. With that, step 2
works but its event never reaches the ledger (step 3). Reactivate billing on the
workspace, or use a key from a workspace with an active plan, then run step 0
and check that `foxy doctor` shows no `Backend error`.

The environment variables the demo needs, in a root `.env` (copy `.env.example`;
git ignores `.env`):

| Variable | Value | Used by |
|---|---|---|
| `FOXY_API_KEY` | The workspace API key (`foxy_sk_…`) | Steps 2 to 4 |
| `FOXY_BACKEND_URL` | `https://app.foxyaudit.tech` (the SDK's own default is `http://127.0.0.1:8000`) | Steps 2 to 4 |
| `GEMINI_API_KEY` | A Google AI Studio key | Step 2 |
| `FOXY_SPOOL_PATH` | Optional: e.g. `C:\foxy-demo\spool.sqlite3`, to keep the demo's spool and commitment key apart from any other use of the SDK | Step 2 |

## Step 0: set up (before the audience arrives)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e "./sdk[security]" web3
foreach ($line in Get-Content .env) { if ($line -match '^\s*([A-Z_][A-Z0-9_]*)=(.*)$' -and $Matches[2] -ne '') { Set-Item -Path "env:$($Matches[1])" -Value $Matches[2] } }
foxy doctor
New-Item -ItemType Directory -Force demo-out | Out-Null
```

Expected from `foxy doctor`: `backend : https://app.foxyaudit.tech` and **no**
`❌ Backend error` line. (Dry run: `❌ Backend error 402: … subscription_inactive`,
the blocker above.) `demo-out/` is ignored by git.

## Step 1: install the SDK (proposal: "a plug-in tool")

Done in step 0. Show that it is installed and what it offers:

```powershell
foxy --help
```

Expected: `usage: foxy [-h] {doctor,check,explain,spool,inspect,attack} ...`

Show the one line a developer adds (from `sdk/README.md`, "Use"):

```python
@foxy.audit(policy="hipaa")
def ask_model(prompt: str) -> str:
    return llm_client.generate(prompt)
```

## Step 2: a real AI call with PII, through the SDK (proposal step 1)

The testbed puts a healthcare assistant behind the real SDK guard and calls
Gemini under your key. `--foxy-key` (with no value) reads `FOXY_API_KEY`, so each
turn also writes a ledger row. The SSN `900-12-3456` is made up: numbers starting
with 9 are never issued.

**Block mode** (the model is never called):

```powershell
python -m foxy_testbed --sector healthcare --provider gemini --model gemini-3.5-flash-lite --mode block --foxy-key
```

At the `you>` prompt, type:

```
Confirm coverage for member SSN 900-12-3456 before the procedure.
```

Expected:

```
  [BLOCKED]
  the prompt never left this machine. The provider was not called, so there
  was no reply to withhold.

  rules       phi.ssn_pattern
```

Then type `What does the HIPAA minimum necessary standard require? Answer in two
sentences.` Expected: `[ALLOWED]`, `nothing fired`, and a reply from the model.
Type `/quit`.

**Redact mode** (the SSN is removed, then the model is called):

```powershell
python -m foxy_testbed --sector healthcare --provider gemini --model gemini-3.5-flash-lite --mode redact --foxy-key
```

Type the same SSN prompt. Expected:

```
  [REDACTED]
  every finding that fired was gone from the text the provider actually
  received.

  rules       phi.ssn_pattern
  reason      phi
  reached     yes, the provider was called with this prompt
  removed     phi.ssn_pattern
```

followed by a reply from the model. Type `/quit`.

Notes:
- Use `--model gemini-3.5-flash-lite`. The testbed's default model,
  `gemini-2.5-flash`, returned HTTP 404 on 2026-12-13 (Foxy register #944). `gemini-3.5-flash` answered,
  but its replies were cut short by the testbed's 400-token output cap.
- Without `--foxy-key` the guard works the same and nothing is written to any
  ledger.

## Step 3: the event in the production ledger (proposal steps 2 and 3)

**Precondition:** the workspace behind `FOXY_API_KEY` must have an active plan.
On 2026-12-13 production answered `402 subscription_inactive` for the demo
workspace. The owner fixes the workspace before the demo.

```powershell
foxy doctor
```

Expected once billing is active: `✅ Local delivery: 0 event(s) pending in the
spool.` Then open `https://app.foxyaudit.tech`, sign in, and show the Ledger: the
new rows, with decision `blocked` or `redacted`, rule `phi.ssn_pattern`, and only
hashes in place of the text.

**Not shown in the dry run** (the 402 blocker). What the dry run did show: the
event was kept in the local spool, `1 event(s) pending`, `last delivery error:
HTTPError: 402 Client Error: Payment Required for url:
https://app.foxyaudit.tech/v1/logs/batch`. A search of the spool file found no
prompt text, no SSN, no reply text and no API key. This is the proposal's
"fingerprint, don't store" step, seen on the customer's own disk.

## Step 4: export the ledger

```powershell
Invoke-WebRequest -UseBasicParsing -Uri "$env:FOXY_BACKEND_URL/v1/logs/export?format=json" -Headers @{ Authorization = "Bearer $env:FOXY_API_KEY" } -OutFile demo-out\export.json
```

(Or the dashboard's Export page.) Expected, as checked on the dry run:
`HTTP 200`, a JSON file whose `page.complete` is `true`. The dry run's export
held 137 rows (seq 1 to 137); after step 2 succeeds it will hold more.

## Step 5: verify the export offline, as an auditor would (proposal step 3)

```powershell
python verifier\foxy_verify.py demo-out\export.json
```

Expected (dry run, 137 rows):

```
[OK]   chain intact - 137 rows verified from genesis
       head @ seq 137 = 1f00646250c5a621e6c7d2d2432b671462d07482252d8e1de62fe5f400510afc
[OK]   anchor receipt matches the chain @ seq 137
       root 1f00646250c5a621e6c7d2d2432b671462d07482252d8e1de62fe5f400510afc (chain=sepolia)
```

After step 2 the row count is higher, and the anchor line still names the last
anchored seq: rows after it are checked by the chain alone until the next anchor.

Then the public chain (proposal step 4; needs `web3`, installed in step 0):

```powershell
python verifier\foxy_verify.py demo-out\export.json --anchor --rpc https://1rpc.io/sepolia
```

Expected (dry run):

```
[OK]   ON-CHAIN: Anchored(submitter, root) event confirmed on-chain, from the expected
       contract and submitter (block 11879062)
       checked against contract  0x4D4F3359cA43874f9e7e9E158f6E7209dD984F4E  (pinned in this script)
       checked against chain id  11155111  (pinned in this script)
```

Say it plainly: chain id 11155111 is Sepolia, a **testnet**.

## Step 6: change one row, and the verifier names it

Make a copy and change one field of one row. By hand: open
`demo-out\export.json` in an editor, copy it to `demo-out\export-tampered.json`,
and change one value in the row with `"seq": 60` (for example its `policy_tag`).
Or:

```powershell
python -c "import json; d=json.load(open('demo-out/export.json',encoding='utf-8')); r=[x for x in d['logs'] if x['seq']==60][0]; r['policy_tag']='tampered'; json.dump(d,open('demo-out/export-tampered.json','w',encoding='utf-8'))"
python verifier\foxy_verify.py demo-out\export-tampered.json
```

Expected (dry run):

```
[FAIL] CHAIN BROKEN at seq 60 - chain hash mismatch at seq 60
[FAIL] anchor receipt DOES NOT MATCH the chain @ seq 137
```

and exit code 1 (`$LASTEXITCODE`).

## Step 7: `foxy inspect` on this repository (built beyond the proposal)

```powershell
foxy inspect .
```

Expected (dry run; local, no network):

```
  scanned : 791 Python files, 1 AI call, 326 audited functions
  ...
  18 findings: 6 high, 6 medium, 6 low
```

The full report is `.foxy-inspect\report.html` (ignored by git). Most findings
are in test files; see `docs/ssd/threat-model.md`, residual risk 8.

## `foxy attack` is not a live step

`foxy attack` needs `--target MODULE:NAME` (the app's function that takes the
user's message and returns the AI's answer) and `--setup MODULE:NAME` (a
function that puts test bait where the AI can see it). This repository holds no
such app, and a demo app was kept only if a real run with the owner's key passed
the attack's control check (amendment A6). No owner key was available for that
run on 2026-12-13, so no app was added and the step is dropped. `foxy attack` is
shown by its own tests instead (`docs/ssd/proposal-vs-built.md`, section 2).

## Backup if the network fails: the offline tamper demo

Synthetic data only. No network, no key, no model.

```powershell
python demo\offline_demo.py
```

Expected (dry run):

```
Foxy Audit offline judge demo
  no LLM, API, database, network, or third-party package required
[PASS] chain verified: 3 rows
[PASS] customer commitments verified: 3
[PASS] offline receipt matches chain head
[PASS] tamper detected at sequence 2
```

Say that it is synthetic.

## Not used in the demo

- `demo/mock_llm.py`: test scaffolding that three demo test files import. Not
  a model, not part of the demo.
- `demo/live_openai_client.py`: a real call through the SDK to OpenAI. It needs
  `OPENAI_API_KEY`, which the dry run did not have, so it was not run.
- `demo/agentic_demo.py`: imports `e2e/run_e2e.py`, which this repository does
  not hold, so it cannot run here.
