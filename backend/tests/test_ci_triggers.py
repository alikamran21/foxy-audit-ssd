"""#357 · the CI trigger table, pinned. #473 · and what each run spends.

Owner decision 2026-09-21 (register #357): keep `cancel-in-progress: true`; add
`docs/**`, `**/*.md` and the issue tool (now in foxy-extras) to push's `paths-ignore`;
move `backend-integration` and `dast-scan` OFF push — they run on
`pull_request`, a scheduled run and `workflow_dispatch`; the cheap jobs stay on
every push. The measured facts behind it are in ci.yml's header.

#473 (ci-lean, 2026-10-05): the schedule was weekly, Monday 02:17 UTC (monthly
since L69); `backend-integration` waits on the `changes` job (`sdk-and-chain`
did too, until iris-b10), a plain `git diff --name-only`, and runs only when
what it tests changed (the schedule and the dispatch run everything); every job
has a `timeout-minutes` above its measured run and under an hour. The gate's
own script is driven here, against a throwaway repository, not grepped.

iris-b10 (superseded by L69, 2026-11-19, which takes it off push):
`sdk-and-chain` ran on every push again, with no `needs` and no `if`. It is the
only job that runs the backend hermetic, dashboard, admin console, sale page,
checkout, e2e, demo and dataset guards, so the gate left a backend-only or a
sale-page-only merge with none of them in CI. The `changes` job stays, for
`backend-integration` alone.

iris-b11: and the `changes` job does not run on a push. `backend-integration`
never runs on one, so its billed minute bought nothing there.

L69 (the owner, 2026-11-19, after November's 2,000 free minutes ran out on the
18th): the heavy checks leave push. `sdk-and-chain` and `sale-page-guards` carry
the off-push condition with no path gate (N1), so a push runs the four push jobs
alone (N2): `desktop-compile`, `secret-scan`, `dependency-scan` and `pip-audit`.
The schedule is monthly, 02:17 UTC on the 1st (O3). The gate diffs with
`--no-renames`, an empty diff runs everything, and `backend-integration` skips
only on the gate's explicit 'false'. `sdk-and-chain`'s cap is 56.

Parsed as YAML, not grepped, so a trigger inside a comment cannot satisfy it
(the timezone pins in tests/integration/test_timezone_independence.py learned
that the hard way). Hermetic: stdlib + pyyaml, which the sdk-and-chain job
installs and backend/requirements-test.txt pins. Driving the gate also needs
bash with git beside it; without them that test skips and says why.
"""
from __future__ import annotations

import math
import os
import pathlib
import re
import shutil
import subprocess

import pytest
import yaml

_CI = pathlib.Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml"

#: The two jobs that were 21 of the ~27 minutes a run cost at #357.
_EXPENSIVE = ("backend-integration", "dast-scan")
#: L69 · what a push to main runs, and nothing else (the owner's N2, 2026-11-19): about 7 billed minutes a push.
_PUSH_JOBS = ("secret-scan", "dependency-scan", "pip-audit", "desktop-compile")
#: #577 · the two jobs the guard suites run in, each with its cap stated in the header. L69 · off push since the
#: owner's N1 (2026-11-19): 26.8 and 12.8 of a push's 46.6 billed minutes over ten green push runs.
_GUARD_JOBS = ("sdk-and-chain", "sale-page-guards")
#: L69 · each guard job's longest green run, which its header statement names: sdk-and-chain's of the ten green push
#: runs from 42419223751 to 44392070337 (44392070337), sale-page-guards' of #577's thirteen.
_LONGEST_GREEN = {"sdk-and-chain": "32m26s", "sale-page-guards": "9m27s"}
#: #473 · the job whose `git diff --name-only` decides which gated jobs a run needs.
_GATE = "changes"
#: The condition that takes a job off push and leaves it on everything else.
_OFF_PUSH = "github.event_name != 'push'"
#: #473 · each gated job's whole condition (iris-b10: backend-integration's alone). L69 · it skips only on an explicit
#: 'false': a gate that failed, or wrote nothing, runs it ("a gate that cannot see does not skip"). `!cancelled()` is
#: what lets it run when the job it needs failed; GitHub skips such a job unless its `if` holds a status function.
_GATED = {
    "backend-integration": _OFF_PUSH + " && !cancelled() && needs.changes.outputs.backend != 'false'",
}
#: #473 · each job's billed minutes in run 37189176786 (ci.yml's header); the gate's own is its minimum.
#: #577 · the two guard jobs' longest green runs, rounded up: sale-page-guards 9m27s and sdk-and-chain 8m39s, read
#: from the steps of the 13 green push runs the header names (the split jobs had not run yet). Before the split
#: sdk-and-chain's was 16 (#574) and the one job's longest green run 17m28s.
#: L69 · sdk-and-chain's longest green run of the ten from 42419223751 to 44392070337 was 32m26s, so 33.
_MEASURED = {"backend-integration": 25, "sdk-and-chain": 33, "sale-page-guards": 10, "dast-scan": 3,
             "desktop-compile": 3, "dependency-scan": 1, "pip-audit": 1, "secret-scan": 1, "changes": 1}
#: #473 · what a push or a pull request changed, and whether backend-integration then runs.
_CASES = {
    "docs only": (["docs/SETUP.md", "README.md"], False),
    "the sale page only": (["foxy-sale-page/index.html", "foxy-sale-page/site.css"], False),
    # L47 · the site's guard suites left the served folders; a change to them alone still needs no backend run
    "the sale page's tests only": (["tests/sale_page/test_c4_controls.py", "tests/sale_page/conftest.py"], False),
    "the checkout's tests only": (["tests/checkout/test_checkout_page.py"], False),
    "the dashboard only": (["foxy-dashboard/foxy-audit-premium.html"], False),
    "the desktop and its requirements": (["desktop/auth_windows.py", "desktop/requirements.txt"], False),
    "another workflow": ([".github/workflows/deploy.yml"], False),
    "backend code": (["backend/app/worker.py"], True),
    "a migration": (["backend/migrations/versions/0089_next.py"], True),
    "a backend requirements file": (["backend/requirements-test.txt"], True),
    "the chain": (["backend/app/chain.py"], True),
    "the sdk": (["sdk/src/foxy_audit/spool.py"], True),
    "the verifier": (["verifier/foxy_verify.py"], False),
    "this workflow": ([".github/workflows/ci.yml"], True),
}


def _workflow() -> dict:
    return yaml.safe_load(_CI.read_text(encoding="utf-8"))


def _triggers(wf: dict) -> dict:
    # PyYAML reads a bare `on:` key as the boolean True (YAML 1.1).
    return wf[True] if True in wf else wf["on"]


def _gate_step() -> dict:
    (step,) = [s for s in _workflow()["jobs"][_GATE]["steps"] if "git diff --name-only" in (s.get("run") or "")]
    return step


def test_push_ignores_docs_and_markdown_and_keeps_the_original_two() -> None:
    ignored = _triggers(_workflow())["push"]["paths-ignore"]
    for pattern in ("docs/architecture.svg", "docs/architecture-slide.pptx"):
        assert pattern in ignored, f"the pre-#357 ignore {pattern!r} was dropped"
    for pattern in ("docs/**", "**/*.md"):
        assert pattern in ignored, f"#357's ignore {pattern!r} is missing from push"
    # LICENSE is asserted by tests/sale_page/test_owner_divergences.py; a licence
    # change is exactly the commit that must run CI.
    assert "LICENSE" not in ignored and "**/LICENSE" not in ignored


def test_push_is_still_scoped_to_main() -> None:
    assert _triggers(_workflow())["push"]["branches"] == ["main"]


def test_the_monthly_run_and_the_dispatch_exist() -> None:
    """L69 (O3, the owner, 2026-11-19) · monthly, 02:17 UTC on the 1st, just after the free minutes reset. #473 made it
    weekly on Mondays; a nightly run was 37 job-minutes a night against 2,000 a month. 02:17 is an off-minute: GitHub
    queues on-the-hour schedules behind everyone else's."""
    on = _triggers(_workflow())
    assert "workflow_dispatch" in on, "the owner's on-demand full run is gone"
    crons = [entry["cron"] for entry in on.get("schedule") or []]
    assert crons == ["17 2 1 * *"], f"the schedule is not 02:17 UTC on the 1st of each month: {crons}"


def test_the_expensive_jobs_are_off_push_and_on_everything_else() -> None:
    jobs = _workflow()["jobs"]
    for name in _EXPENSIVE:
        cond = (jobs[name].get("if") or "").strip()
        assert cond.startswith(_OFF_PUSH), (
            f"{name} runs on every push again (19 + 2 minutes a push at #357): its condition is {cond!r}")
    assert jobs["dast-scan"]["if"].strip() == _OFF_PUSH, (
        "dast-scan must exclude push and nothing else, or the monthly/PR/dispatch runs lose it too")


def test_the_gated_jobs_wait_on_the_path_gate() -> None:
    """#473 · backend-integration runs only when what it tests changed. It needs the gate and reads its output:
    without the `needs`, the output is empty and the job would run on every pull request. L69 · it skips only on the
    gate's explicit 'false', so a gate that failed or wrote nothing runs it, and `!cancelled()` keeps it from being
    skipped behind a failed gate."""
    jobs = _workflow()["jobs"]
    for name, cond in _GATED.items():
        assert jobs[name].get("needs") in (_GATE, [_GATE]), f"{name} does not wait on the `{_GATE}` job"
        assert (jobs[name].get("if") or "").strip() == cond, f"{name}'s condition is {jobs[name].get('if')!r}"


@pytest.mark.parametrize("name", _GUARD_JOBS)
def test_the_guard_jobs_run_off_push_with_no_path_gate(name) -> None:
    """L69 (N1, the owner, 2026-11-19) · sdk-and-chain and sale-page-guards were 26.8 and 12.8 of a push's 46.6 billed
    minutes, and November's 2,000 free minutes were gone by the 18th. They leave push with exactly dast-scan's
    condition: every pull request, the monthly run and the dispatch run them, and MAIN's gate runs every one of their
    suites before every merge. No `needs` and no path gate: Step 0 measured that they read nearly every directory, so
    honest path lists would have run them on 15 and 19 of November's 19 pushes. (iris-b10 had put sdk-and-chain back
    on every push, with no `if` and no `needs`, for the guards no other job runs; that is the trade the owner made.)"""
    job = _workflow()["jobs"][name]
    assert (job.get("if") or "").strip() == _OFF_PUSH, f"{name} runs on a push: its condition is {job.get('if')!r}"
    assert job.get("needs") is None, f"{name} waits on {job.get('needs')!r}; a path gate would skip it on a pull request"
    assert set(_gate_step()["env"]) == {"EVENT", "BASE", "BACKEND_PATHS"}, (
        "the gate computes a list for a job that no longer reads one")


def test_the_gate_is_off_push_because_nothing_reads_it_there() -> None:
    """iris-b11 · on a push `backend-integration` never runs, so `changes` would spend a billed minute for nothing.
    Off push and on everything else, exactly as `dast-scan`; the job that reads it must keep its own `if`."""
    jobs = _workflow()["jobs"]
    assert (jobs[_GATE].get("if") or "").strip() == _OFF_PUSH, jobs[_GATE].get("if")
    assert all(cond.startswith(_OFF_PUSH) for cond in _GATED.values())


def test_a_push_runs_exactly_the_four_push_jobs() -> None:
    """L69 (N2) · a push to main runs desktop-compile (the job that caught d1ffe260's red), secret-scan,
    dependency-scan and pip-audit, about 7 billed minutes, and nothing else. Each of the four runs on every event:
    no condition, no `needs`. Every other job carries the off-push condition."""
    jobs = _workflow()["jobs"]
    on_push = sorted(name for name, job in jobs.items() if not str(job.get("if") or "").strip().startswith(_OFF_PUSH))
    assert on_push == sorted(_PUSH_JOBS), f"a push runs {on_push}, not the four push jobs {sorted(_PUSH_JOBS)}"
    for name in _PUSH_JOBS:
        assert jobs[name].get("if") is None and jobs[name].get("needs") is None, (
            f"{name} gained a condition or a `needs`; the push jobs run on every event")
    assert set(jobs) == set(_PUSH_JOBS) | set(_GUARD_JOBS) | set(_EXPENSIVE) | {_GATE}, (
        "a job was added or removed; decide which side of the minutes plan it is on")


def test_a_push_cancels_only_the_push_it_supersedes() -> None:
    """cancel-in-progress stays (owner decision); the GROUP carries the event
    name so a push to main cannot cancel the monthly run, whose ref is also main."""
    cc = _workflow()["concurrency"]
    assert cc["cancel-in-progress"] is True
    assert "github.event_name" in cc["group"] and "github.ref" in cc["group"], cc["group"]


def test_every_job_has_a_timeout_above_its_run_and_under_an_hour() -> None:
    """#473 · GitHub's default timeout is six hours. A cap under an hour bounds what a hung job can burn; one at
    least half again its measured run does not kill a healthy one."""
    jobs = _workflow()["jobs"]
    assert set(_MEASURED) == set(jobs), "a job's measured run is not recorded here"
    for name, job in jobs.items():
        cap = job.get("timeout-minutes")
        assert isinstance(cap, int), f"{name} has no timeout-minutes: a hung run could burn six hours"
        assert 1.5 * _MEASURED[name] <= cap < 60, (
            f"{name}'s cap of {cap} minutes is not between half again its {_MEASURED[name]}-minute run and an hour")


def _comments() -> str:
    """Every comment in ci.yml, its `#` taken off and the lines joined, so a sentence the file wraps reads as one."""
    lines = _CI.read_text(encoding="utf-8").splitlines()
    return " ".join(line.strip().lstrip("#").strip() for line in lines if line.lstrip().startswith("#"))


#: #578 · a header statement of a guard job's green runs and the cap they set. L69 · a second form, for a cap that
#: twice the longest run would put past the hour every cap here stays under: it states what twice would be.
_CAP_STATEMENT = re.compile(r"(?P<name>[\w-]+) took (\d+)m(\d\d)s to (?P<m>\d+)m(?P<s>\d\d)s\. Its cap is (?P<cap>\d+)"
                            r"(?:, twice its longest green run|: twice its longest green run is (?P<twice>\d+), past "
                            r"the hour every cap here stays under)\.")


@pytest.mark.parametrize("name", _GUARD_JOBS)
def test_each_guard_job_has_the_cap_the_header_states(name) -> None:
    """#578, per job since #577 · the header gives each guard job's cap a rule of its own, "twice its longest green
    run". The test above holds every cap only to half again a measured run, which let a cap of 24 pass while the
    header said 30. This holds each job's `timeout-minutes` to the number the header states for it, that number to the
    rule, and the job's own comment to the same longest run.

    L69 · the statement must name the job's measured longest green run (`_LONGEST_GREEN`), so a stale statement is not
    read as the current one. sdk-and-chain's was 32m26s: twice that is 65, past the hour, and the owner's cap is 56
    (MAIN, Amendment 1). Its statement says so, and the cap is held to half again the run and under the hour instead."""
    text = _comments()
    found = [m for m in _CAP_STATEMENT.finditer(text) if m["name"] == name]
    assert found, f"ci.yml's header no longer states {name}'s green runs and the rule its cap follows"
    longest = f"{found[0]['m']}m{found[0]['s']}s"
    assert longest == _LONGEST_GREEN[name], (
        f"the header's first statement for {name} names {longest}, not its measured longest green run "
        f"{_LONGEST_GREEN[name]}")
    seconds = int(found[0]["m"]) * 60 + int(found[0]["s"])
    rule, stated = math.ceil(2 * seconds / 60), int(found[0]["cap"])
    if found[0]["twice"] is None:
        assert stated == rule, f"the header states {name} a cap of {stated}; twice {longest} is {rule}"
    else:
        assert int(found[0]["twice"]) == rule and rule >= 60, (
            f"the header says twice {longest} is {found[0]['twice']}, past the hour; it is {rule}")
        assert 1.5 * seconds / 60 <= stated < 60, f"{name}'s stated cap {stated} is not half again {longest} and under an hour"
    cap = _workflow()["jobs"][name]["timeout-minutes"]
    assert cap == stated, f"{name}'s timeout-minutes is {cap}; the header states {stated}"
    assert re.search(r"(?:#577|L69) · " + re.escape(name) + r": [^()]*\(" + re.escape(longest) + r"\)", text), (
        f"{name}'s own comment names another longest run than {longest}")


#: Every guard suite CI runs on a push, and the job that runs it (#577: the sale page's alone in its own).
_SUITES = {"pytest sdk/tests -q": "sdk-and-chain", "pytest sdk/tests_testbed -q": "sdk-and-chain",
           "python -m pytest tests --ignore=tests/integration -q": "sdk-and-chain", "pytest verifier -q": "sdk-and-chain",
           "pytest foxy-dashboard -q": "sdk-and-chain", "pytest tests/checkout -q": "sdk-and-chain",
           "pytest foxy-adminpage -q": "sdk-and-chain", "pytest e2e -q": "sdk-and-chain", "pytest demo -q": "sdk-and-chain",
           "pytest tests/sale_page -q": "sale-page-guards"}


def test_every_guard_suite_runs_in_exactly_one_guard_job() -> None:
    """#577 · splitting the job must not drop a suite (register #55: a guard nothing runs is not a guard) or bill one
    twice."""
    jobs = _workflow()["jobs"]
    for command, owner in _SUITES.items():
        holders = [name for name in _GUARD_JOBS
                   if any(command in (step.get("run") or "") for step in jobs[name]["steps"])]
        assert holders == [owner], f"{command!r} runs in {holders}, not in {owner} alone"


def test_the_sale_page_job_installs_what_the_sale_page_suite_imports() -> None:
    """#577 · the sale-page suite imports pyyaml at module scope (test_compliance_claims.py), the pinned docs builder
    (test_sdk_manual.py) and the SDK and its testbed. Without one, collection fails and every sale-page guard goes dark
    while the step merely looks red (#258, #298). #816 (L85, F7 Amendment 66) · and Pillow at the backend's pin:
    lane xmas's tests import it (test_xmas_season.py), and the masters checks skip without it."""
    steps = _workflow()["jobs"]["sale-page-guards"]["steps"]
    install = " ".join(s.get("run") or "" for s in steps
                       if "pip install" in (s.get("run") or "") and "tests/sale_page" not in (s.get("run") or ""))
    for need in ('pip install -e "./sdk[security]"', "pytest", "pyyaml", "-r docs/sdk/requirements.txt",
                 "pillow==13.0.0"):
        assert need in install, f"sale-page-guards does not install {need!r}"


def _install_lines(job: str, step_words: str) -> list[str]:
    steps = [s for s in _workflow()["jobs"][job]["steps"] if step_words in (s.get("name") or "")]
    assert len(steps) == 1, f"{job}: {len(steps)} steps named {step_words!r}"
    return [line.strip() for line in (steps[0].get("run") or "").splitlines() if "pip install" in line]


def test_the_two_test_jobs_install_the_security_add_on_and_the_clean_install_stays_plain() -> None:
    """L73 (foxy-extras plans/features-2027/f6-security-holes.md, Amendment 2): the SDK's own tests and the sale
    page's manual tests run with Bandit, the `security` add-on, so the code check's tests run in CI; the clean
    install proves the plain `pip install foxy-audit` an outside user does, without it."""
    assert 'pip install -e "./sdk[security]"' in _install_lines("sdk-and-chain", "Install SDK + pytest")
    assert 'pip install -e "./sdk[security]"' in _install_lines("sale-page-guards", "Install SDK + pytest")
    clean = _install_lines("sdk-and-chain", "Clean-venv install")
    assert "/tmp/cleanenv/bin/pip install ./sdk" in clean and not any("[security]" in line for line in clean)


def test_deploys_quick_tests_install_the_sdk_as_ci_does() -> None:
    """#747 (L74, f6-security-holes.md, Amendment 8, B10): deploy.yml's quick tests run sdk/tests too, whose `bandit`
    fixture fails, never skips, without the `security` add-on. Its line installing the SDK is ci.yml's sdk-and-chain
    line, so the two cannot drift apart again."""
    deploy = yaml.safe_load((_CI.parent / "deploy.yml").read_text(encoding="utf-8"))
    steps = [s for s in deploy["jobs"]["quick-tests"]["steps"] if "Install SDK" in (s.get("name") or "")]
    assert len(steps) == 1, f"quick-tests: {len(steps)} steps named 'Install SDK'"
    theirs = [line.strip() for line in (steps[0].get("run") or "").splitlines()
              if "pip install" in line and "./sdk" in line]
    ours = [line for line in _install_lines("sdk-and-chain", "Install SDK + pytest") if "./sdk" in line]
    assert theirs == ours == ['pip install -e "./sdk[security]"'], (theirs, ours)


def test_the_sdk_suites_run_line_installs_the_security_add_on() -> None:
    """#747 · the run line in sdk/tests/test_sdk.py's docstring is what a developer copies: it names the add-on."""
    first = (_CI.parents[2] / "sdk" / "tests" / "test_sdk.py").read_text(encoding="utf-8").split('"""')[1]
    assert 'pip install -e "./sdk[test,security]"' in first, first


def test_the_library_audit_checks_the_security_add_on_too() -> None:
    """L73 rework 1 (f6-security-holes.md, Amendment 4, R6): the `pip-audit` job audits what it installs, so it
    installs the SDK with its `security` add-on: Bandit and the packages it brings are checked for known holes."""
    assert 'pip install -r backend/requirements.txt "./sdk[security]"' in _install_lines("pip-audit", "Install deps")


def test_the_path_gate_is_a_plain_git_diff() -> None:
    """#473 · no third-party action: the checkout, with full history so a push's `before` is there to diff
    against, and one shell step whose two outputs are the job's."""
    gate = _workflow()["jobs"][_GATE]
    uses = [s["uses"] for s in gate["steps"] if "uses" in s]
    assert uses and all(u.startswith("actions/checkout@") for u in uses), uses
    assert gate["steps"][0].get("with", {}).get("fetch-depth") == 0, "the gate cannot diff a shallow clone"
    step = _gate_step()
    assert gate["outputs"] == {"backend": "${{ steps.%s.outputs.backend }}" % step["id"]}


@pytest.mark.parametrize("case", sorted(_CASES))
def test_the_path_list_picks_what_each_change_needs(case) -> None:
    paths, backend = _CASES[case]
    picked = any(re.search(_gate_step()["env"]["BACKEND_PATHS"], p) for p in paths)
    assert picked == backend, f"{paths}: backend-integration would be {'on' if picked else 'off'}"


def test_the_header_states_the_measured_facts() -> None:
    """The decision rests on numbers; the file that implements it carries them,
    so the next person to touch the trigger table argues with the measurement
    rather than with a memory of it."""
    text = _CI.read_text(encoding="utf-8")
    for fact in ("438 pushes", "16 days", "125 were docs-only", "27 Linux job-minutes",
                 "backend-integration 19",
                 # #473
                 "run 37189176786", "37 job-minutes a run", "2,000 minutes a month", "October had used 151",
                 # #574
                 "run 38672391863", "15m16s",
                 # #577
                 "10m44s to 17m28s", "306 s to 541 s", "17 to 25 job-minutes", "sdk-and-chain 11 to 18",
                 "18 to 26 a push", "about 75 pushes", "38868762469",
                 # L69
                 "42419223751", "44392070337", "41 to 53", "mean 46.6", "sdk-and-chain 26.8", "sale-page-guards 12.8",
                 # L69 rework 1 (T5) · whole phrases, so a changed figure inside one cannot pass
                 "Dashboard guards step took 13m28s to 21m15s", "885 to 906", "15 of November's 19 pushes",
                 "19 of 19", "about 7 a push", "about 1,790", "--no-renames", "2,004"):
        assert _bounded(fact).search(text), f"ci.yml's header no longer states {fact!r}"


def _bounded(fact: str) -> re.Pattern:
    """L69 rework 2 (U3) · a fact that begins or ends with a figure cannot take an extra digit there: "about 1,790"
    passed "about 1,7900", and "15 of November's 19 pushes" passed "115 of ...". A sentence's own full stop or comma
    after a figure still matches."""
    head = r"(?<!\d)(?<!\d[,.])" if fact[0].isdigit() else ""
    tail = r"(?!\d|[,.]\d)" if fact[-1].isdigit() else ""
    return re.compile(head + re.escape(fact) + tail)


def test_the_header_marks_its_superseded_lines() -> None:
    """L69 rework 1 (T4) · #473's "the schedule is WEEKLY" and IRIS-B10's "sdk-and-chain runs on EVERY push again" are
    dated history the L69 section below them overturns, and a reader who stops at them reads the opposite of what
    runs. Each says so where it stands."""
    lines = _CI.read_text(encoding="utf-8").splitlines()
    (weekly,) = [line for line in lines if "1. the schedule is WEEKLY, Monday 02:17 UTC" in line]
    assert weekly.endswith("(the owner's call; monthly since L69, below);"), weekly
    (end,) = [i for i, line in enumerate(lines) if line.endswith("It cost 3 minutes a push then.")]
    assert lines[end + 1] == "# Superseded by L69 below (the owner, 2026-11-19): sdk-and-chain runs off push.", (
        f"the line after IRIS-B10's paragraph is {lines[end + 1]!r}")
    # L69 rework 2 (U4) · #473's item 2 named the scheduled run weekly twice, and this module's docstring said the
    # schedule is weekly and sdk-and-chain runs on every push. Plan Amendment 3's words, read flattened, so a rewrap
    # cannot hide them.
    comments, doc = _comments(), " ".join((__doc__ or "").split())
    for where, text, now, before in (
            ("ci.yml", comments, "besides the scheduled run and", "besides the weekly run and"),
            ("ci.yml", comments, "The scheduled run and", "The weekly run and"),
            ("this module's docstring", doc, "the schedule was weekly, Monday 02:17 UTC (monthly since L69);",
             "the schedule is weekly, Monday 02:17 UTC;"),
            ("this module's docstring", doc, "iris-b10 (superseded by L69, 2026-11-19, which takes it off push): "
             "`sdk-and-chain` ran on every push again,", "iris-b10: `sdk-and-chain` runs on every push again,")):
        assert now in text, f"{where} does not say {now!r}"
        assert before not in text, f"{where} still says {before!r}"


#: L69 rework 1 (T3) · comments that said a guard suite runs on every push, with the words they say now (plan
#: Amendment 2). Each file's comment and docstring text is read flattened: comment marks dropped, whitespace squashed.
_REWORDED = {
    ".github/workflows/docs.yml": (
        "No push runs it (L69, 2026-11-19): a push's comparison waits for a pull request or the monthly run, and MAIN's "
        "gate runs the whole sale-page suite before every merge.",
        "A push that changes only a chapter runs no job"),
    "backend/tests/test_docs_workflow.py": (
        "The constraint the whole file is shaped by: the sale-page guards make this comparison on every pull request "
        "and in the monthly run, and since L69 (2026-11-19) no push runs them, to save CI minutes, so a push trigger "
        "here would spend the minutes the owner chose to save.",
        "already make this comparison on every push"),
    "foxy-dashboard/test_g9_forced_colors.py": (
        "So the measured guards execute in CI on every pull request and in the monthly run (never on a push since L69, "
        "2026-11-19), better coverage than was claimed",
        "So the measured guards execute on every push"),
    "foxy-dashboard/test_r4_systems_ui.py": (
        "so these execute in CI on every pull request and in the monthly run (never on a push since L69), the same "
        "arrangement",
        "so these execute on every push"),
    "tests/sale_page/test_px_contrast.py": (
        "(sale-page-guards bills every pull request and the monthly run; MAIN's code-review of L6)",
        "(sdk-and-chain bills every push;"),
}


def _flat_comments(path: pathlib.Path) -> str:
    """The file's text with each line's leading comment mark (`#` or `#:`) dropped and all whitespace squashed."""
    lines = path.read_text(encoding="utf-8").splitlines()
    return " ".join(" ".join(re.sub(r"^\s*#:?", "", line) for line in lines).split())


@pytest.mark.parametrize("rel", sorted(_REWORDED))
def test_the_comments_that_said_every_push_say_when_ci_runs(rel) -> None:
    """L69 rework 1 (T3) · since the owner's N1 no push runs sdk-and-chain or sale-page-guards, and these comments
    still said their suites run (or bill) on every push."""
    text = _flat_comments(_CI.parents[2] / rel)
    now, before = _REWORDED[rel]
    assert now in text, f"{rel} does not say {now!r}"
    assert before not in text, f"{rel} still says {before!r}"


# ── #473 · the gate's own script, driven ─────────────────────────────────────


def _bash_with_git() -> str | None:
    """A bash that runs, with git beside it. On Windows Git's own bash comes first: the `bash` on PATH can be the
    WSL launcher (#286, tests/integration/test_timezone_independence.py), which cannot see this host's paths."""
    candidates = []
    if os.name == "nt":
        candidates.append(os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Git", "bin", "bash.exe"))
    candidates += [shutil.which("bash"), "/bin/bash"]
    for exe in candidates:
        if not exe or not os.path.isfile(exe):
            continue
        try:
            probe = subprocess.run([exe, "-c", "git --version"], capture_output=True, text=True,
                                   encoding="utf-8", errors="replace", timeout=30)
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
        if probe.returncode == 0 and probe.stdout.startswith("git version"):
            return exe
    return None


def _run(bash: str, script: str, cwd: pathlib.Path, **env: str) -> subprocess.CompletedProcess:
    # The throwaway repository reads no global or system git config: no signing, hooks or templates of the host's.
    full = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", **env)
    return subprocess.run([bash, "-c", script], cwd=cwd, env=full, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=60)


#: L69 · a file moved out of a gated folder, unchanged. With rename detection on (git's default since 2.9),
#: `git diff --name-only` names only the new path, so the gate read such a pull request as "backend unchanged" and
#: backend-integration skipped (Step 0, measured with git 2.51). `--no-renames` names both.
_MOVES = {"a backend file moved out of backend/": ("backend/app/moved_out.py", "tools/moved_out.py")}


@pytest.fixture(scope="module")
def gate_repo(tmp_path_factory) -> tuple:
    """A repository holding one base commit and, on top of it, one commit per case and per move. Returns (bash, repo,
    base sha, {case or move: commit sha})."""
    bash = _bash_with_git()
    if bash is None:
        pytest.skip("no bash with git beside it on this host, so the gate's script cannot be driven here")
    repo = tmp_path_factory.mktemp("gate-repo")
    lines = ["set -e", "git init -q .", "git config user.email gate@ci-lean.invalid", "git config user.name gate",
             "echo base > base.txt"]
    for source, _ in _MOVES.values():
        lines += [f"mkdir -p \"$(dirname '{source}')\"", f"printf 'line %s\\n' 1 2 3 4 5 6 7 8 > '{source}'"]
    lines += ["git add -A", "git commit -q -m base", "base=$(git rev-parse HEAD)", "echo \"base $base\""]
    for i, case in enumerate(sorted(_CASES)):
        lines.append(f"git checkout -q --detach \"$base\"")
        for path in _CASES[case][0]:
            lines += [f"mkdir -p \"$(dirname '{path}')\"", f"echo 'case {i}' >> '{path}'"]
        lines += ["git add -A", f"git commit -q -m 'case {i}'", f"echo \"case{i} $(git rev-parse HEAD)\""]
    for i, move in enumerate(sorted(_MOVES)):
        source, target = _MOVES[move]
        lines += [f"git checkout -q --detach \"$base\"", f"mkdir -p \"$(dirname '{target}')\"",
                  f"git mv '{source}' '{target}'", f"git commit -q -m 'move {i}'", f"echo \"move{i} $(git rev-parse HEAD)\""]
    made = _run(bash, "\n".join(lines), repo)
    assert made.returncode == 0, made.stdout + made.stderr
    shas = dict(line.split() for line in made.stdout.splitlines() if line.startswith(("base ", "case", "move")))
    heads = {case: shas[f"case{i}"] for i, case in enumerate(sorted(_CASES))}
    heads.update({move: shas[f"move{i}"] for i, move in enumerate(sorted(_MOVES))})
    return bash, repo, shas["base"], heads


def _drive(gate_repo, head: str, event: str, base: str) -> dict:
    bash, repo, _, _ = gate_repo
    step = _gate_step()
    out = repo / "github-output.txt"
    out.write_text("", encoding="utf-8")
    # `bash -e`, as the runner runs a step with no `shell:`, after checking out the commit under test.
    ran = _run(bash, f"set -e\ngit checkout -q --detach {head}\n" + step["run"], repo, EVENT=event, BASE=base,
               GITHUB_OUTPUT=out.as_posix(), BACKEND_PATHS=step["env"]["BACKEND_PATHS"])
    assert ran.returncode == 0, ran.stdout + ran.stderr
    outputs = dict(line.split("=", 1) for line in out.read_text(encoding="utf-8").splitlines() if "=" in line)
    # Proof the step ran rather than a harness that never started: it wrote its output.
    assert set(outputs) == {"backend"}, (outputs, ran.stdout, ran.stderr)
    return outputs


@pytest.mark.parametrize("case,event", [(case, "push") for case in sorted(_CASES)]
                         + [("backend code", "pull_request"), ("the verifier", "pull_request")])
def test_the_gate_runs_what_a_change_needs(gate_repo, case, event) -> None:
    """A push diffs against the commit it moved main from (`before`), a pull request against its base: here both
    are the base commit, and HEAD is the change. Every case as a push; a pull request differs only in where `BASE`
    comes from, so two cases that pick opposite jobs stand for it."""
    _, _, base, heads = gate_repo
    _, backend = _CASES[case]
    assert _drive(gate_repo, heads[case], event, base) == {"backend": str(backend).lower()}


#: L69 · in the cannot-see table, a `BASE` that is the head under test itself: the diff is empty.
_SAME_AS_HEAD = "=head"


@pytest.mark.parametrize("event,base", [
    ("schedule", ""),
    ("workflow_dispatch", ""),
    ("push", "0" * 40),                     # a new branch's `before`
    ("push", "1234567890abcdef" * 2 + "12345678"),   # a force-pushed head the clone never fetched
    ("pull_request", ""),
    ("push", _SAME_AS_HEAD),                # L69 · an empty diff
    ("pull_request", _SAME_AS_HEAD),        # L69 · a pull request whose base is its head
])
def test_the_monthly_run_the_dispatch_and_a_diff_that_cannot_be_taken_run_everything(gate_repo, event, base) -> None:
    """A gate that cannot see does not skip. HEAD here is a docs-only change, which a push would gate off. L69 · an
    empty diff is a gate that saw nothing, not a change that needs nothing: it runs everything too."""
    _, _, _, heads = gate_repo
    head = heads["docs only"]
    assert _drive(gate_repo, head, event, head if base == _SAME_AS_HEAD else base) == {"backend": "true"}


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_a_file_moved_out_of_a_gated_folder_runs_the_gated_job(gate_repo, event) -> None:
    """L69 · the rename hole. A pull request that moves a file out of backend/ changes backend/ as surely as one that
    deletes it; the gate must name the old path as well as the new, which `--no-renames` does."""
    _, _, base, heads = gate_repo
    move = "a backend file moved out of backend/"
    assert not re.search(_gate_step()["env"]["BACKEND_PATHS"], _MOVES[move][1]), "the move's target is itself gated"
    assert _drive(gate_repo, heads[move], event, base) == {"backend": "true"}


# ── #536 · every third-party action on a commit SHA ──────────────────────────

#: Every workflow in the repository: the guard covers all four, not only this one.
_WORKFLOWS = sorted(_CI.parent.glob("*.yml"))


def _uses() -> list[tuple[str, str, str]]:
    """(workflow, `uses:` value, the comment on its line) for every step that names an action, read line by line so
    the version comment beside a pinned SHA is part of what is checked. A `uses:` inside a comment is not a step."""
    found = []
    for path in _WORKFLOWS:
        for line in path.read_text(encoding="utf-8").splitlines():
            m = re.match(r"\s*(?:-\s+)?uses:\s*(\S+)\s*(?:#\s*(.*))?$", line)
            if m:
                found.append((path.name, m[1], (m[2] or "").strip()))
    return found


def test_the_guard_reads_every_workflow() -> None:
    names = {p.name for p in _WORKFLOWS}
    assert {"ci.yml", "deploy.yml", "docs.yml", "release.yml"} <= names, names
    assert len(_uses()) > 20, "the `uses:` scan found almost nothing; the pattern no longer reads the files"


#: #536 (L7 rework 1) · a curl or wget of a GitHub release asset: code fetched by tag at run time, which a re-pushed
#: asset replaces as a moved tag does.
_RELEASE_ASSET = re.compile(r"\b(?:curl|wget)\b.*https?://\S*/releases/download/")


def _run_scripts() -> list[tuple[str, str, list[str]]]:
    """(workflow, step name, the step's shell lines) for every `run:` step, and for the deploy job's ssh `script:`."""
    out = []
    for path in _WORKFLOWS:
        jobs = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("jobs") or {}
        for job_name, job in jobs.items():
            for step in job.get("steps") or []:
                script = step.get("run") or (step.get("with") or {}).get("script")
                if isinstance(script, str):
                    out.append((path.name, step.get("name") or job_name, script.splitlines()))
    return out


def _unchecked_downloads(lines: list[str]) -> list[str]:
    """The release-asset downloads in one step's shell that can run before a sha256 check: one piped straight into
    another command, one whose next command line is not `sha256sum -c`, or a step with no 64-hex value to check."""
    code = [l.strip() for l in lines if l.strip() and not l.strip().startswith("#")]
    bad = []
    for i, line in enumerate(code):
        if not _RELEASE_ASSET.search(line):
            continue
        if "|" in line:
            bad.append(f"piped before any check: {line}")
        elif i + 1 >= len(code) or not re.search(r"\bsha256sum\s+(-c|--check)\b", code[i + 1]):
            bad.append(f"not followed by `sha256sum -c`: {line}")
        elif not any(re.search(r"\b[0-9a-f]{64}\b", l) for l in code):
            bad.append(f"no sha256 value in the step to check it against: {line}")
    return bad


def test_every_downloaded_release_binary_is_checked_by_sha256_before_it_runs() -> None:
    """#536, #484 (L7 rework 1) · an action pinned by SHA cannot move, but a binary fetched by URL at run time can:
    gitleaks' `curl | tar` ran whatever the release served, and appimagetool's `continuous` file is replaced in place.
    Every curl or wget of a release asset writes a file, and the next command checks it with `sha256sum -c` against a
    value written in the step, before it is extracted, made executable or run."""
    found, bad = 0, []
    for wf, step, lines in _run_scripts():
        found += sum(1 for l in lines if _RELEASE_ASSET.search(l) and not l.strip().startswith("#"))
        bad += [f"{wf} ({step}): {b}" for b in _unchecked_downloads(lines)]
    assert found >= 3, f"the scan found {found} release downloads (gitleaks twice, appimagetool); it reads nothing"
    assert not bad, "release binaries that can run before their sha256 is checked:\n  " + "\n  ".join(bad)


def test_the_download_rule_catches_what_it_must() -> None:
    url = "https://github.com/o/r/releases/download/v1/tool.tar.gz"
    sha = "0" * 64
    assert _unchecked_downloads([f'curl -sSfL -o t.tgz "{url}"', f'echo "{sha}  t.tgz" | sha256sum -c -']) == []
    assert _unchecked_downloads([f'curl -sSfL "{url}" | tar -xzf - tool'])
    assert _unchecked_downloads([f"wget -q {url} -O t", "chmod +x t", f'echo "{sha}  t" | sha256sum -c -'])
    assert _unchecked_downloads([f"wget -q {url} -O t", "sha256sum -c t.sha256"])
    assert _unchecked_downloads([f"wget -q {url} -O t"])


def test_every_third_party_action_is_pinned_to_a_commit_sha() -> None:
    """#536 · a tag or a branch can be moved under us: on 2026-03-19 76 of `aquasecurity/trivy-action`'s 77 tags were
    force-pushed to a credential stealer (CVE-2026-33634). A 40-hex commit SHA cannot move. Each pin carries the
    release it was taken from in a comment on its line, so the next bump is read, not guessed. GitHub's own
    `actions/*` stay on their major tags (MAIN, 2026-10-17)."""
    loose, unnamed = [], []
    for wf, ref, comment in _uses():
        action, _, version = ref.partition("@")
        if action.startswith("actions/"):
            continue
        if not re.fullmatch(r"[0-9a-f]{40}", version):
            loose.append(f"{wf}: {ref}")
        elif not re.match(r"v?\d+(\.\d+)*$", comment.split()[0] if comment else ""):
            unnamed.append(f"{wf}: {ref} (comment {comment!r})")
    assert not loose, f"third-party actions on a tag or a branch, which can be moved: {loose}"
    assert not unnamed, f"pinned SHAs with no version comment naming the release they were taken from: {unnamed}"
