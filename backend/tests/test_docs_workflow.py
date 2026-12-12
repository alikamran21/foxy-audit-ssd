"""#404 · the docs job exists, and it cannot trigger itself.

`docs/sdk/build_doc.py` imports `markdown`, pinned since the #225 gate in
`docs/sdk/requirements.txt` — but nothing rebuilt the docs, so a pin that makes
a build reproducible guarded no job and a forgotten rebuild shipped a stale
page with every test green.

⚠ The job is DISPATCH-ONLY on purpose. It was made so while the Actions minutes
were blocked; it stays so because CI already makes the same comparison
(tests/sale_page/test_sdk_manual.py, in the sale-page guards: on every pull request,
in the monthly run and on dispatch, never on a push, since L69), MAIN's gate runs it
before every merge, and the owner kept the minutes a trigger would cost (#541,
MAIN 2026-10-17; #590, the owner 2026-10-20). `docs.yml` carries
`workflow_dispatch` and nothing else, and this file fails if a trigger is added.

Parsed as YAML, not grepped, so a trigger inside a comment cannot satisfy it,
nor fail it. (test_ci_triggers.py learned the same lesson from the timezone pins.)

Hermetic: stdlib + pyyaml, which the sdk-and-chain job installs and
backend/requirements-test.txt pins.
"""
from __future__ import annotations

import pathlib
import re
import sys

import pytest
import yaml

_WORKFLOWS = pathlib.Path(__file__).resolve().parents[2] / ".github" / "workflows"
_DOCS = _WORKFLOWS / "docs.yml"

#: The only trigger this job may carry: CI's sale-page guards already run its comparison (#541).
_ALLOWED = {"workflow_dispatch"}
#: Anything here would make it run without anyone asking, and be billed.
_COSTS_MONEY = ("push", "pull_request", "schedule", "pull_request_target")


def _workflow(path: pathlib.Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _triggers(wf: dict) -> dict:
    # PyYAML reads a bare `on:` key as the boolean True (YAML 1.1).
    return wf[True] if True in wf else wf["on"]


def test_the_docs_workflow_exists():
    assert _DOCS.is_file(), (
        "#404 · nothing rebuilds the SDK docs again, so the markdown pin "
        "guards no job")


def test_it_cannot_trigger_itself():
    """The constraint the whole file is shaped by: the sale-page guards make this comparison on every pull request
    and in the monthly run, and since L69 (2026-11-19) no push runs them, to save CI minutes, so a push trigger here
    would spend the minutes the owner chose to save."""
    on = _triggers(_workflow(_DOCS))
    assert set(on) == _ALLOWED, (
        f"docs.yml triggers on {sorted(on)}; it may carry workflow_dispatch and nothing else")
    for event in _COSTS_MONEY:
        assert event not in on, f"docs.yml would run on {event} and be billed"


def test_it_says_why_it_has_no_trigger_and_what_the_build_reads():
    """A dispatch-only job with no note is indistinguishable from a broken one."""
    text = _DOCS.read_text(encoding="utf-8")
    assert "#404" in text, "the job does not name the entry it closes"
    assert "test_sdk_manual.py" in text, "the job does not say WHY it has no automatic trigger"
    # sale-sdk-manual: the build writes the manual's site pages too, and reads
    # docs.html's chrome, so a check of docs/sdk alone would miss half of it.
    assert "'foxy-sale-page/manual*.html'" in text and "foxy-sale-page/docs.html" in text, (
        "the job's notes leave out the manual's pages or the chrome they are built from")


def test_it_installs_the_pin_rebuilds_and_fails_on_a_dirty_tree():
    """The three steps that make it a check rather than a rebuild."""
    jobs = _workflow(_DOCS)["jobs"]
    assert len(jobs) == 1, f"one job, got {sorted(jobs)}"
    steps = " ".join(str(s.get("run", "")) for s in next(iter(jobs.values()))["steps"])
    assert "pip install -r docs/sdk/requirements.txt" in steps, (
        "the job does not install the pin that makes the build reproducible")
    assert "python docs/sdk/build_doc.py" in steps, "the job does not rebuild"
    assert "git status --porcelain docs/sdk" in steps, (
        "the job rebuilds and never compares the result to what is committed")
    assert "'foxy-sale-page/manual*.html'" in steps.split("git status --porcelain", 1)[1].split("\n", 1)[0], (
        "the dirty check does not cover the manual's pages, which build_doc.py writes too (sale-sdk-manual)")
    assert "exit 1" in steps, "a dirty tree does not fail the job"


def test_the_deploy_and_release_workflows_stay_dispatch_only():
    """deploy.yml SSHes to the production VM and release.yml publishes to PyPI.
    Both run only when dispatched, and only in foxyaudit-prod (the tests below);
    adding a docs job must not have given either of them a trigger. A missing
    file fails here rather than passing unread (#590)."""
    for name in ("deploy.yml", "release.yml"):
        path = _WORKFLOWS / name
        assert path.is_file(), f"{name} is not in .github/workflows, so nothing here can say it is dispatch-only"
        on = _triggers(_workflow(path))
        assert "push" not in on and "schedule" not in on, (
            f"{name} gained an automatic trigger; it must stay dispatch-only")


#: cutover-prep A1 · the production repository, through the VM's ssh alias for its read-only deploy key.
_PROD_CLONE = "git clone git@github-foxyaudit-prod:Foxy-Audit/foxyaudit-prod.git"


def test_the_deploy_job_clones_the_repository_production_serves():
    """cutover-prep A1 · the VM has pulled from Foxy-Audit/foxyaudit-prod since 2026-09-23, and the original repository
    is archived after the cut-over. A deploy onto a VM with no checkout clones the private production repository,
    through the ssh alias whose deploy key can read it; the original's https URL is gone from both workflows, and so
    are the retired freeze notes (the Alibaba freeze, "restore at merge-back")."""
    steps = _workflow(_WORKFLOWS / "deploy.yml")["jobs"]["deploy"]["steps"]
    (script,) = [s["with"]["script"] for s in steps if "script" in s.get("with", {})]
    assert _PROD_CLONE in script, "the deploy job does not clone the production repository"
    for name in ("deploy.yml", "release.yml"):
        text = (_WORKFLOWS / name).read_text(encoding="utf-8").lower()
        for retired in ("fatimaatta-09", "alibaba", "merge-back"):
            assert retired not in text, f"{name} still names {retired!r}"


#: rework 1 A-R5 · the one repository the deploy and the publish jobs may act from.
_PROD_ONLY = "github.repository == 'Foxy-Audit/foxyaudit-prod'"
_SET_URL = "git remote set-url origin git@github-foxyaudit-prod:Foxy-Audit/foxyaudit-prod.git"


def test_the_deploy_points_an_existing_checkout_at_production_before_it_fetches():
    """A-R5 · the clone URL only reaches a VM with no checkout. A checkout cloned from the original repository keeps
    its own remote, so the job sets it before the fetch and a dispatch always deploys foxyaudit-prod."""
    steps = _workflow(_WORKFLOWS / "deploy.yml")["jobs"]["deploy"]["steps"]
    (script,) = [s["with"]["script"] for s in steps if "script" in s.get("with", {})]
    assert _SET_URL in script, "the existing checkout's remote is never set"
    assert script.index(_SET_URL) < script.index("git fetch origin main"), "the remote is set after the fetch"


def test_the_deploy_and_every_publish_job_run_only_in_the_production_repository():
    """A-R5 · a dispatch here, even on a v* ref, can neither deploy nor publish. Every job that SSHes to the VM or
    publishes carries the repository in its condition; a publish job also still needs a v* tag ref."""
    deploy_jobs = _workflow(_WORKFLOWS / "deploy.yml")["jobs"]
    assert _PROD_ONLY in (deploy_jobs["deploy"].get("if") or ""), deploy_jobs["deploy"].get("if")
    release_jobs = _workflow(_WORKFLOWS / "release.yml")["jobs"]
    publish = sorted(name for name in release_jobs if name.startswith("publish"))
    assert publish == ["publish-github-release", "publish-installers-to-vm", "publish-pypi"], publish
    for name in publish:
        cond = release_jobs[name].get("if") or ""
        assert _PROD_ONLY in cond and "startsWith(github.ref, 'refs/tags/v')" in cond, (name, cond)
        assert " && " in cond and "||" not in cond, (name, cond)



# ── #484 · the deploy job deploys what was gated; the release workflow's reach ──

def _deploy_script() -> str:
    steps = _workflow(_WORKFLOWS / "deploy.yml")["jobs"]["deploy"]["steps"]
    (script,) = [s["with"]["script"] for s in steps if "script" in s.get("with", {})]
    return script


def test_the_deploy_job_runs_only_from_main_in_production():
    """#484 · the deploy job checked the repository and nothing else, so a dispatch on any branch of foxyaudit-prod
    reached the VM. It now also needs the `main` ref."""
    cond = _workflow(_WORKFLOWS / "deploy.yml")["jobs"]["deploy"].get("if") or ""
    assert _PROD_ONLY in cond and "github.ref == 'refs/heads/main'" in cond, cond
    assert " && " in cond and "||" not in cond, cond


def test_the_deploy_puts_the_vm_on_the_gated_commit_not_whatever_main_is_at_ssh_time():
    """#484 · the gate jobs test the dispatched commit (`github.sha`), and the VM used to reset to `origin/main` as it
    stood when the SSH session opened: a push in between deployed a commit nothing had gated. The script resets to
    the dispatched SHA, and only when it is on `origin/main`."""
    script = _deploy_script()
    assert "${{ github.sha }}" in script, "the deploy does not name the commit the gate jobs tested"
    assert "git reset --hard origin/main" not in script, "the VM still resets to whatever main is at SSH time"
    assert 'git reset --hard "$SHA"' in script
    assert 'git merge-base --is-ancestor "$SHA" origin/main' in script, "a dispatched SHA off main would deploy"
    assert script.index("git fetch origin main") < script.index("git merge-base --is-ancestor")


def test_the_deploy_never_moves_the_vm_back_to_an_older_commit():
    """A re-run of an old dispatch keeps that run's `github.sha`, which is still on `origin/main`, so the ancestor
    check alone let a re-run reset production to older code under migrations that only go forward. Before #484 a
    re-run took whatever main was. The dispatched SHA must also descend from the commit the VM is on."""
    script = _deploy_script()
    gate = 'git merge-base --is-ancestor "$PREV" "$SHA"'
    assert gate in script, "a re-run of an old dispatch would move the VM back to its older commit"
    assert script.index('PREV="$(git rev-parse HEAD') < script.index(gate) < script.index('git reset --hard "$SHA"')


def test_the_deploy_runs_git_under_umask_022():
    """Git under `umask 077` once wrote 600 files and nginx answered 403 for about two minutes (cut-over W4); every
    hand deploy since runs git under `umask 022`. The workflow's script did not."""
    script = _deploy_script()
    assert "umask 022" in script, "the deploy script runs git under whatever umask the SSH session has"
    assert script.index("umask 022") < script.index("git fetch origin main"), "the umask is set after git runs"


def test_the_release_workflow_grants_write_only_to_the_job_that_needs_it():
    """#484 · `contents: write` and `id-token: write` were workflow-wide, so they reached the build jobs, which run
    third-party code (PyInstaller, Inno Setup from choco, pip without hashes). The workflow reads; the one job that
    creates the release writes contents. The PyPI job publishes with PYPI_API_TOKEN, so it holds no OIDC scope (L7
    rework 1: `id-token: write` sat there "for later"); Trusted Publishing adds it back in the commit that turns it
    on, with the `password:` line gone."""
    wf = _workflow(_WORKFLOWS / "release.yml")
    assert wf.get("permissions") == {"contents": "read"}, wf.get("permissions")
    jobs = wf["jobs"]
    granted = {name: job["permissions"] for name, job in jobs.items() if "permissions" in job}
    assert granted == {
        "publish-github-release": {"contents": "write"},
        "publish-pypi": {"contents": "read"},
    }, granted
    for name, job in jobs.items():
        token = any("PYPI_API_TOKEN" in str((s.get("with") or {}).get("password", "")) for s in job.get("steps", []))
        assert not (token and "id-token" in (job.get("permissions") or {})), (
            f"{name} publishes with PYPI_API_TOKEN and still asks for an OIDC token")


#: #484 · the appimagetool v1.18.0 was built with (2026-10-12): AppImageKit's `continuous` asset, last replaced on
#: 2025-07-26, 8,811,712 bytes. Named by its sha256 because its URL can be replaced.
_APPIMAGETOOL_SHA256 = "b90f4a8b18967545fda78a445b27680a1642f1ef9488ced28b65398f2be7add2"


def test_the_appimage_tool_is_checked_by_its_sha256_before_it_runs():
    """#484 · the AppImage step downloaded appimagetool from a release named `continuous` and ran it. The URL still
    names that release; the file must hash to the pin before it is made executable, or the step stops."""
    steps = _workflow(_WORKFLOWS / "release.yml")["jobs"]["build-desktop"]["steps"]
    (run,) = [s["run"] for s in steps if "appimagetool" in (s.get("run") or "")]
    assert f"{_APPIMAGETOOL_SHA256}  appimagetool" in run, "the downloaded appimagetool is not checked against its pin"
    assert "sha256sum -c" in run
    assert run.index("sha256sum -c") < run.index("chmod +x appimagetool") < run.index("./appimagetool"), (
        "appimagetool is made executable or run before its hash is checked")


# ── #541 · the workflow headers describe the setup that runs ─────────────────

def _comment_text(path: pathlib.Path) -> str:
    return " ".join(line.strip().lstrip("#").strip() for line in path.read_text(encoding="utf-8").splitlines()
                    if line.lstrip().startswith("#"))


def test_the_deploy_header_names_no_missing_file_and_no_caddy_edge():
    """#541 · deploy.yml's header said the stack ran "Caddy serving the three sites over TLS" and sent the reader to a
    DEPLOYMENT.md that does not exist. Host nginx with certbot is the edge, and every file it names is in the repo."""
    text = _comment_text(_WORKFLOWS / "deploy.yml")
    assert "Caddy serving" not in text, "deploy.yml still says Caddy serves the sites"
    assert "host nginx" in text.lower()
    root = _WORKFLOWS.parents[1]
    for name in sorted(set(re.findall(r"\b[\w./-]+\.md\b", text))):
        assert list(root.rglob(pathlib.Path(name).name)), f"deploy.yml's header points at {name}, which is not in the repo"


def test_docs_yml_says_the_true_reason_it_has_no_automatic_trigger():
    """#541 · the header said the Actions minutes were exhausted. They were restored by 2026-10-06; the job stays
    dispatch-only because tests/sale_page/test_sdk_manual.py makes the same comparison inside the sale-page guards
    ci.yml runs (MAIN, 2026-10-17). When ci.yml runs them is held by the test below."""
    text = _comment_text(_DOCS)
    assert "exhausted" not in text.lower() and "MINUTES RESET" not in text, "docs.yml still blames the minutes"
    assert "test_sdk_manual.py" in text, "docs.yml does not say what checks the docs in CI"


def test_docs_yml_says_when_ci_makes_its_comparison():
    """#590 · docs.yml said CI makes the comparison "on every push". Since #357 ci.yml's push trigger ignores
    `docs/**` and `**/*.md`, so a push that changes only a chapter runs no job: the comparison runs on a pull
    request and in the monthly run (weekly until L69, 2026-11-19), and MAIN's gate runs the sale-page suite before
    every merge (the owner kept it so, 2026-10-20). L69 · and since the owner's N1 the sale-page guards never run on a
    push at all. Read from ci.yml, so the sentence has to follow the trigger."""
    ci = _workflow(_WORKFLOWS / "ci.yml")
    triggers = _triggers(ci)
    ignored = (triggers.get("push") or {}).get("paths-ignore") or []
    text = " ".join(_comment_text(_DOCS).lower().split())
    if "docs/**" in ignored or "**/*.md" in ignored:
        assert "every push" not in text, "docs.yml says CI compares the docs on every push; a docs-only push runs nothing"
        assert "pull request" in text and "monthly" in text and "before every merge" in text, (
            "docs.yml does not say what does run the comparison: a pull request, the monthly run, MAIN's gate")
    if "github.event_name != 'push'" in str(ci["jobs"]["sale-page-guards"].get("if") or ""):
        assert "never on a push" in text, "docs.yml does not say the sale-page guards never run on a push"
    assert "schedule" in triggers, "ci.yml has no monthly run; docs.yml's reason for having no trigger moved"


def test_docs_yml_does_not_call_the_dispatch_only_workflows_frozen():
    """#590 · docs.yml said deploy.yml and release.yml are "frozen by owner rule". Since the cut-over they run only
    when dispatched, this repository holds neither the VM's nor PyPI's secret, and nobody dispatches them here
    (CLAUDE.md §5); the dispatch-only test holds their triggers, not a freeze."""
    assert "frozen" not in _comment_text(_DOCS).lower(), "docs.yml still calls deploy.yml and release.yml frozen"


def test_a_missing_workflow_file_fails_the_dispatch_only_check(tmp_path, monkeypatch):
    """#590 · the dispatch-only check skipped a workflow file that was not there, so deleting release.yml passed it."""
    (tmp_path / "docs.yml").write_bytes(_DOCS.read_bytes())
    (tmp_path / "deploy.yml").write_bytes((_WORKFLOWS / "deploy.yml").read_bytes())
    monkeypatch.setattr(sys.modules[__name__], "_WORKFLOWS", tmp_path)
    with pytest.raises(AssertionError, match="release.yml"):
        test_the_deploy_and_release_workflows_stay_dispatch_only()
