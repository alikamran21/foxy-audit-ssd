"""L71 · #729 with #647 · the nginx-driven tests run on production's nginx, and CI pulls the image they name.

Three test files serve blocks of deploy/nginx-foxyaudit.conf in a real nginx, in a container (their DRIVEN tests):
tests/sale_page/test_l26_redirect.py, tests/sale_page/test_l41_private_files.py and
backend/tests/test_deploy_auth_zone.py. #729 (2026-11-19): they ran `nginx:1.28-alpine` while production's host nginx
moved to 1.30.7, so "proved in nginx 1.28" stopped describing the server that runs the template. #647 (2026-11-03):
CI never pulled the image, and each driven test skips without it, so on the runner every one of them skipped and only
their static twins ran.

Now the three files name one image, production's version pinned by its digest (a tag can be pushed again under the
same name; a digest names the bytes). Every ci.yml job that runs a suite holding one of them pulls exactly that image
before the suite and sets NGINX_DRIVEN_REQUIRED to "1"; with the flag, a missing Docker or image fails the driven
tests, naming the image, and without it (a laptop) they skip, saying why, as before. deploy.yml's quick-tests job
(dispatch only, and never dispatched: production is deployed by hand) also runs the backend hermetic suite, with no
pull and no flag, so its driven tests skip there; L71 leaves that workflow as it is.

Hermetic: stdlib, pyyaml and git. The flag test runs each file's driven tests in a child pytest with the image renamed
to one no machine holds, so it needs neither Docker nor the image.
"""
from __future__ import annotations

import os
import pathlib
import posixpath
import re
import shlex
import subprocess
import sys

import pytest
import yaml

REPO = pathlib.Path(__file__).resolve().parents[2]
CI = REPO / ".github" / "workflows" / "ci.yml"
#: Production's nginx: `Server: nginx/1.30.7`, read from https://foxyaudit.tech/ signed out (2026-11-20 19:42 UTC); the
#: VM's host nginx is 1.30.7-1~noble since 2026-11-19 (register #728, #729). When production moves, this, the image
#: and deploy/Caddyfile's statement move together.
PRODUCTION = "1.30.7"
#: Each driven file, and the folder its suite runs from in CI (the sale page's from the root, the hermetic suite's
#: from backend/), which is where the flag test runs it.
DRIVEN = {"tests/sale_page/test_l26_redirect.py": ".", "tests/sale_page/test_l41_private_files.py": ".",
          "backend/tests/test_deploy_auth_zone.py": "backend"}
#: Every file that says which nginx the driven tests prove: the three, and the two templates' comments.
STATED = [*DRIVEN, "deploy/nginx-foxyaudit.conf", "deploy/Caddyfile"]
FLAG = "NGINX_DRIVEN_REQUIRED"
#: A driven file's image, as it names it: one line at the module's top level.
IMAGE_LINE = re.compile(r'^IMAGE = "([^"\n]*)"$', re.M)
#: A stated nginx version: "nginx 1.30", "nginx:1.30.7-alpine", "nginx/1.30.7", "nginx is 1.30.7".
VERSION = re.compile(r"\bnginx(?:[ :/]| is )(\d+\.\d+(?:\.\d+)?)")


def _text(rel: str) -> str:
    return (REPO / rel).read_text(encoding="utf-8")


def _images() -> dict[str, list[str]]:
    return {rel: IMAGE_LINE.findall(_text(rel)) for rel in DRIVEN}


def test_the_driven_files_are_the_three_that_name_an_nginx_image():
    """A fourth file that serves the template in nginx joins DRIVEN, so every rule below reaches it too."""
    found = subprocess.run(["git", "grep", "-l", "-E", '^IMAGE = "nginx:', "--", "*.py"], cwd=REPO,
                           capture_output=True, text=True, encoding="utf-8", check=True).stdout.split()
    assert sorted(found) == sorted(DRIVEN), found


def test_the_three_files_name_one_image_pinned_by_its_digest():
    """A tag can be pushed again under the same name; a digest names the bytes. The multi-platform index's digest, so
    the runner and a laptop pull the same release, each for its own platform."""
    images = _images()
    assert all(len(found) == 1 for found in images.values()), f"each driven file names its IMAGE once: {images}"
    named = {found[0] for found in images.values()}
    assert len(named) == 1, f"the driven files name {len(named)} images: {images}"
    (image,) = named
    assert re.fullmatch(r"nginx:[\w.-]+@sha256:[0-9a-f]{64}", image), f"{image} carries no digest"


def test_the_image_and_every_statement_name_production_s_nginx():
    """#729 · the image's tag is production's version, deploy/Caddyfile states production's Server header, and every
    nginx version the five files state is that version or its major.minor: none still says 1.28."""
    for rel, found in _images().items():
        tags = [image.split("@")[0] for image in found]
        assert tags == [f"nginx:{PRODUCTION}-alpine"], f"{rel} serves {tags}; production runs nginx {PRODUCTION}"
    assert f"(`Server: nginx/{PRODUCTION}`)" in _text("deploy/Caddyfile"), "deploy/Caddyfile states another Server"
    for rel in STATED:
        said = VERSION.findall(" ".join(_text(rel).split()))
        assert said, f"{rel} states no nginx version: the scan no longer reads it"
        wrong = sorted({v for v in said if v != PRODUCTION and not PRODUCTION.startswith(v + ".")})
        assert not wrong, f"{rel} states nginx {wrong}; production runs {PRODUCTION}"


def _under(rel: str, top: str) -> bool:
    return top == "." or rel == top or rel.startswith(top + "/")


def _driven_run_by(step: dict) -> set[str]:
    """The driven files a step's pytest commands collect: under a path a command names (from the step's
    working-directory), and not under one of its --ignore paths."""
    held, home = set(), step.get("working-directory") or "."
    for line in (step.get("run") or "").splitlines():
        if "pytest" not in line:
            continue
        words = shlex.split(line, comments=True)
        if words[:1] == ["pytest"]:
            args = words[1:]
        elif words[:3] == ["python", "-m", "pytest"]:
            args = words[3:]
        else:
            continue
        paths = [posixpath.normpath(posixpath.join(home, a)) for a in args if not a.startswith("-")]
        ignored = [posixpath.normpath(posixpath.join(home, a.split("=", 1)[1])) for a in args
                   if a.startswith("--ignore=")]
        held |= {rel for rel in DRIVEN
                 if any(_under(rel, p) for p in paths) and not any(_under(rel, i) for i in ignored)}
    return held


def test_every_job_that_runs_a_driven_file_pulls_its_image_first_and_requires_it():
    """#647 · each step that runs a suite holding a driven file comes after a step of its job that pulls exactly the
    image that file names, and runs with NGINX_DRIVEN_REQUIRED "1", so on the runner a driven test runs or fails and
    none skips. Read from ci.yml's steps, so a suite moved to another job takes the rule with it."""
    workflow = yaml.safe_load(CI.read_text(encoding="utf-8"))
    images = {rel: found[0] if found else None for rel, found in _images().items()}
    runs, wrong = set(), []
    for name, job in workflow["jobs"].items():
        steps = job.get("steps") or []
        for i, step in enumerate(steps):
            for rel in sorted(_driven_run_by(step)):
                runs.add(rel)
                pull = f"docker pull {images[rel]}"
                if not any((earlier.get("run") or "").strip() == pull for earlier in steps[:i]):
                    wrong.append(f"{name} runs {rel} with no `{pull}` step before it")
                env = {**(workflow.get("env") or {}), **(job.get("env") or {}), **(step.get("env") or {})}
                if env.get(FLAG) != "1":
                    wrong.append(f'{name} runs {rel} without {FLAG}: "1", so a missing image would skip it')
    assert runs == set(DRIVEN), f"no CI step runs {sorted(set(DRIVEN) - runs)}: a guard nothing runs is not a guard"
    assert not wrong, "\n".join(wrong)


#: An image no machine holds: the flag test renames the driven files' image to it, in a child pytest.
ABSENT = "nginx:0.0.0-absent@sha256:" + "0" * 64
#: The child: keep the driven tests (those that use the `served` fixture), point them at ABSENT, run them.
CHILD = (
    "import sys, pytest\n"
    "class Absent:\n"
    "    def pytest_collection_modifyitems(self, config, items):\n"
    "        items[:] = [item for item in items if 'served' in getattr(item, 'fixturenames', ())]\n"
    "        for item in items:\n"
    "            item.module.IMAGE = sys.argv[1]\n"
    "sys.exit(pytest.main(sys.argv[2:], plugins=[Absent()]))\n")


def _child(rel: str, flag: str | None) -> tuple[int, str, str]:
    """(exit code, pytest's last line, all it printed) for rel's driven tests run against ABSENT, from where CI runs
    rel's suite, with the flag set to `flag` or unset."""
    env = {k: v for k, v in os.environ.items() if k != FLAG}
    if flag is not None:
        env[FLAG] = flag
    target = pathlib.PurePosixPath(rel).relative_to(DRIVEN[rel]).as_posix()
    ran = subprocess.run([sys.executable, "-c", CHILD, ABSENT, target, "-q", "-rsE", "--tb=line",
                          "-p", "no:cacheprovider"], cwd=REPO / DRIVEN[rel], env=env,
                         capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    lines = ran.stdout.strip().splitlines()
    return ran.returncode, lines[-1] if lines else "", ran.stdout + ran.stderr


@pytest.mark.parametrize("rel", sorted(DRIVEN))
def test_with_the_flag_a_missing_image_fails_the_driven_tests_and_without_it_they_skip(rel):
    """#647 · CI pulls the image and sets the flag, so there a driven test that cannot reach Docker or the image is a
    failure that names the image; a laptop without them still skips, saying why. Run against ABSENT in a child pytest,
    so it holds on any machine, with Docker or without."""
    code, last, out = _child(rel, "1")
    assert code == 1 and " error" in last and "skipped" not in last and "passed" not in last, (
        f"with {FLAG}=1 and the image missing, {rel}'s driven tests did not fail: {last!r}")
    assert ABSENT in out, f"with {FLAG}=1 the failure does not name the image:\n{out[-2000:]}"
    code, last, out = _child(rel, None)
    assert code == 0 and "skipped" in last and "error" not in last and "passed" not in last, (
        f"without {FLAG}, {rel}'s driven tests did not skip when the image is missing: {last!r}")
    assert ABSENT in out, f"without {FLAG} the skip does not name the image:\n{out[-2000:]}"
