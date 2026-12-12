"""#266 · the environment is part of the gate: the interpreter running this
suite carries exactly what requirements.txt pins.

Third instance of one family in three days (#258, #263, #266): a dev venv ran
starlette 1.3.1 while requirements.txt pinned 0.49.3, so the machine was PATCHED
where CI and production were vulnerable, and its green suite could not have seen
#262 at all. "It passed locally" and "it passed in CI" were separate claims.

This runs in the integration job because that is the one that installs
`-r backend/requirements.txt`; the hermetic job deliberately installs three
packages by hand and would fail here for the wrong reason. Locally it fails the
moment the venv drifts from the file -- above OR below -- which is the whole
point: a suite that is green about a different environment is not evidence.
"""
from __future__ import annotations

import importlib.metadata as md
import pathlib
import re

import pytest

_REQUIREMENTS = pathlib.Path(__file__).resolve().parents[2] / "requirements.txt"
_PIN = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?==([^\s;]+)$")
_RANGE = re.compile(r"^([A-Za-z0-9_.-]+)>=(\d+)[^,]*,<(\d+)$")


def _exact_pins() -> dict[str, str]:
    pins = {}
    for raw in _REQUIREMENTS.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        m = _PIN.match(line)
        if m:
            pins[m.group(1)] = m.group(2)
    return pins


def _bounded_pins() -> dict[str, tuple[int, int]]:
    out = {}
    for raw in _REQUIREMENTS.read_text(encoding="utf-8").splitlines():
        m = _RANGE.match(raw.split("#", 1)[0].strip())
        if m:
            out[m.group(1)] = (int(m.group(2)), int(m.group(3)))
    return out


def test_there_are_pins_to_check() -> None:
    """Anti-vacuity: an empty pin set passes the loop below without reading
    anything. Twenty exact pins on 2026-09-20; the floor is well under that."""
    pins = _exact_pins()
    assert len(pins) >= 15, sorted(pins)
    assert {"starlette", "cryptography", "python-multipart"} <= set(pins)


@pytest.mark.parametrize("name,pinned", sorted(_exact_pins().items()))
def test_the_installed_version_is_the_pinned_one(name: str, pinned: str) -> None:
    try:
        installed = md.version(name)
    except md.PackageNotFoundError:
        pytest.fail(f"{name}=={pinned} is pinned in requirements.txt and not installed "
                    f"in this interpreter -- this suite is not running on the "
                    f"environment CI and production install (#266)")
    assert installed == pinned, (
        f"{name}: requirements.txt pins {pinned}, this interpreter has {installed}. "
        f"A venv patched above the pin cannot see a vulnerability CI and production "
        f"have; one behind it sees defects they do not. Either way a green run here "
        f"is about a different environment. `pip install -r backend/requirements.txt` "
        f"in this venv, or bump the pin deliberately and re-run (#266)")


@pytest.mark.parametrize("name,bounds", sorted(_bounded_pins().items()))
def test_a_bounded_pin_is_inside_its_bounds(name: str, bounds: tuple[int, int]) -> None:
    lo, hi = bounds
    major = int(md.version(name).split(".", 1)[0])
    assert lo <= major < hi, f"{name} {md.version(name)} is outside >={lo},<{hi}"


# ── #355 · the TestClient transport is the one Starlette imports first ──────

_REQUIREMENTS_TEST = _REQUIREMENTS.with_name("requirements-test.txt")
_CI = _REQUIREMENTS.parents[1] / ".github" / "workflows" / "ci.yml"


def test_testclient_runs_on_httpx2_not_the_deprecated_fallback() -> None:
    """Starlette 1.3's testclient does `import httpx2 as httpx` and falls back
    to `httpx` with a StarletteDeprecationWarning. The fallback goes whenever
    Starlette drops it, and 132 of 152 files here drive TestClient. Read off
    the module Starlette actually bound, not off what is installed."""
    import starlette.testclient as testclient
    bound = getattr(testclient, "httpx", None)
    assert bound is not None and bound.__name__ == "httpx2", (
        f"starlette.testclient bound {getattr(bound, '__name__', None)!r}; install "
        f"httpx2 (backend/requirements-test.txt) -- the httpx fallback is deprecated (#355)")


def test_the_test_requirements_pin_httpx2_and_ci_installs_them() -> None:
    text = _REQUIREMENTS_TEST.read_text(encoding="utf-8")
    pins = dict(re.findall(r"^([A-Za-z0-9_.-]+)==([^\s]+)$", text, re.M))
    assert "httpx2" in pins and "httpx" not in pins, pins
    assert pins["httpx2"] == md.version("httpx2"), (pins["httpx2"], md.version("httpx2"))
    ci = _CI.read_text(encoding="utf-8")
    assert "pip install -r backend/requirements-test.txt" in ci
    assert "httpx==0.28.1" not in ci, "the old explicit httpx install is back in ci.yml"

