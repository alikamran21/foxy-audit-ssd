"""iris-b14 · every third-party module the backend hermetic suite reaches is one its CI step installs.

The merge's first Linux run (CI 37382292524) got past the SDK step for the first time, and `sdk-and-chain`'s "Backend
hermetic tests" step then failed 7 tests: `test_concurrent_index_migrations.py` (No module named 'alembic', through
`migrations/concurrent_index.py`) and `test_regex_bound.py` (No module named 'fastapi', through the `app` modules it
walks). The job installs a short list on purpose, and nothing here compared the list with what the suite imports, so
each such test failed for the first time in CI, where the earlier SDK failures had kept the step from ever running.

This reads both sides and compares them, so the next one fails here, on the machine of whoever adds it:

  * **what the job installs:** every `pip install` in that job's steps before the hermetic step, as written in
    ci.yml (a pinned name, `-r <file>`, `-e ./sdk`), and everything those pull in, read from the installed
    distributions' own metadata with the markers evaluated as the ubuntu runner evaluates them;
  * **what the suite reaches:** every import in `backend/tests/*.py` (anywhere in the file: tests import inside
    their bodies), and, through the first-party packages it imports (`app`, `migrations`, `tests`), every
    module-level import of the modules reached that way. An import inside `try: ... except ImportError` or
    `if TYPE_CHECKING:` is optional and not counted. A test that walks `app.__path__` reaches every `app` module.

What it cannot see: a module loaded by path (`importlib.util.spec_from_file_location`) is not followed; the ones
the suite loads today are `app/chain.py` and the migration revisions, whose third-party imports it reaches through
`migrations` anyway. Into an installed package it follows the modules first-party code names and what they import
at their top level, which is how it sees `itsdangerous`: no backend file imports it, but
`starlette.middleware.sessions` does, and it is an optional extra of starlette's, so nothing pulls it in.

Hermetic: stdlib, pyyaml and packaging (pytest's own dependency), and the installed packages' metadata.
"""
from __future__ import annotations

import ast
import functools
import importlib.metadata as metadata
import importlib.util
import pathlib
import re
import shlex
import sys
import tomllib

import pytest
import yaml
from packaging.requirements import Requirement

BACKEND = pathlib.Path(__file__).resolve().parents[1]
REPO = BACKEND.parent
TESTS = BACKEND / "tests"
CI = REPO / ".github" / "workflows" / "ci.yml"
JOB, STEP = "sdk-and-chain", "Backend hermetic tests"
#: Top-level packages under backend/: what the suite imports from them is followed, not installed.
FIRST_PARTY = {"app", "migrations", "tests"}
#: How the job's ubuntu runner reads an environment marker.
RUNNER = {"sys_platform": "linux", "platform_system": "Linux", "os_name": "posix"}
#: An optional package a library asks for only when a feature is used, from inside a function, so no import
#: names it: FastAPI raises "Form data requires python-multipart to be installed" while it builds a route with a
#: `Form`, `File` or `UploadFile` parameter (`fastapi.dependencies.utils.ensure_multipart_is_installed`). Found
#: by simulating the job, not by this scan.
FEATURE_NEEDS = {"fastapi.Form": "python_multipart", "fastapi.File": "python_multipart",
                 "fastapi.UploadFile": "python_multipart"}


def _canon(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# ── what the job installs ─────────────────────────────────────────────────────────────────────────────────────
def pip_installs(ci_text: str) -> tuple[list[str], list[tuple[pathlib.Path, tuple[str, ...]]]]:
    """The requirement specs and the editable paths `pip install` names in the job's steps before the hermetic
    step, read from ci.yml as YAML: a requirement file named with `-r` is read for its specs. L73 · an editable
    path may name extras (`"./sdk[security]"`): each comes back with the path, as a tuple of names."""
    steps = yaml.safe_load(ci_text)["jobs"][JOB]["steps"]
    names = [s.get("name") for s in steps]
    assert STEP in " ".join(n or "" for n in names), f"no step named {STEP!r} in {JOB}: {names}"
    specs, editable = [], []
    for step in steps:
        if STEP in (step.get("name") or ""):
            break
        for line in (step.get("run") or "").splitlines():
            m = re.match(r"\s*(?:python -m )?pip install (.+)$", line)
            if not m:
                continue
            tokens = iter(shlex.split(m.group(1)))
            for token in tokens:
                if token in ("-e", "--editable"):
                    where, extras = re.fullmatch(r"(.+?)(?:\[([^\]]*)\])?", next(tokens)).groups()
                    editable.append(((REPO / where).resolve(),
                                     tuple(e.strip() for e in (extras or "").split(",") if e.strip())))
                elif token in ("-r", "--requirement"):
                    for req in (REPO / next(tokens)).read_text(encoding="utf-8").splitlines():
                        req = req.split("#", 1)[0].strip()
                        if req:
                            specs.append(req)
                elif not token.startswith("-"):
                    specs.append(token)
    return specs, editable


def installed_modules(ci_text: str) -> dict[str, str]:
    """{top-level module: the distribution that provides it} for everything the job's installs put on the
    runner, dependencies included."""
    specs, editable = pip_installs(ci_text)
    modules, queue, seen = {}, [], set()
    for path, extras in editable:
        project = tomllib.loads((path / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        for pkg in (path / "src").iterdir():
            if (pkg / "__init__.py").exists():
                modules[pkg.name] = project["name"]
        queue += [Requirement(dep) for dep in project.get("dependencies", [])]
        queue += [Requirement(dep) for extra in extras for dep in project["optional-dependencies"][extra]]
    queue += [Requirement(spec) for spec in specs]
    while queue:
        req = queue.pop()
        key = (_canon(req.name), tuple(sorted(req.extras)))
        if key in seen:
            continue
        seen.add(key)
        try:
            dist = metadata.distribution(req.name)
        except metadata.PackageNotFoundError:
            # L73 rework 1 (Amendment 4, R5) · the backend's requirements alone do not bring an add-on's packages:
            # name the SDK installs the job makes, with their extras, as it writes them.
            sdks = " and ".join(f'pip install -e "./{p.relative_to(REPO).as_posix()}'
                                + (f'[{",".join(extras)}]"' if extras else '"') for p, extras in editable)
            pytest.fail(f"the job installs {req.name}, which is not installed here, so what it provides cannot be "
                        f"read: install the backend's requirements and the SDK with the add-ons the job names "
                        f"({sdks}) to run this guard")
        for mod in _top_level(dist):
            modules.setdefault(mod, dist.metadata["Name"])
        for dep in dist.requires or []:
            dep = Requirement(dep)
            if dep.marker is None or any(dep.marker.evaluate({**RUNNER, "extra": extra})
                                         for extra in (req.extras or {""})):
                queue.append(dep)
    return modules


def _top_level(dist) -> set[str]:
    listed = dist.read_text("top_level.txt")
    if listed:
        return {line.strip() for line in listed.splitlines() if line.strip()}
    found = set()
    for f in dist.files or []:
        head = f.parts[0]
        if head in ("..", "__pycache__") or head.endswith((".dist-info", ".egg-info", ".data", ".pth")):
            continue
        found.add(head.split(".")[0])
    return found


# ── what the suite reaches ────────────────────────────────────────────────────────────────────────────────────
def _optional(tree) -> set[int]:
    """The import nodes under `try: ... except ImportError` or `if TYPE_CHECKING:`."""
    skip = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Try) and any(
                h.type is not None and re.search(r"\b(ImportError|ModuleNotFoundError)\b", ast.unparse(h.type))
                for h in node.handlers):
            skip |= {id(n) for sub in node.body for n in ast.walk(sub)}
        if isinstance(node, ast.If) and "TYPE_CHECKING" in ast.unparse(node.test):
            skip |= {id(n) for sub in node.body for n in ast.walk(sub)}
    return skip


def _imports(path: pathlib.Path, everywhere: bool) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    skip = _optional(tree)
    out = []
    for node in (ast.walk(tree) if everywhere else tree.body):
        if id(node) in skip:
            continue
        if isinstance(node, ast.Import):
            out += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = ".".join(path.relative_to(BACKEND).with_suffix("").parts[:-node.level])
                module = f"{base}.{node.module}" if node.module else base
            else:
                module = node.module
            out += [module] + [f"{module}.{a.name}" for a in node.names]
    if everywhere and any(isinstance(node, ast.Call) and ast.unparse(node.func).endswith("walk_packages")
                          and node.args and ast.unparse(node.args[0]) == "app.__path__" for node in ast.walk(tree)):
        out += [".".join(p.relative_to(BACKEND).with_suffix("").parts).removesuffix(".__init__")
                for p in sorted((BACKEND / "app").rglob("*.py"))]
    return out


def _first_party_file(name: str) -> pathlib.Path | None:
    parts = name.split(".")
    for candidate in (BACKEND.joinpath(*parts).with_suffix(".py"), BACKEND.joinpath(*parts, "__init__.py"),
                      TESTS.joinpath(*parts).with_suffix(".py")):
        if candidate.is_file():
            return candidate
    return None


def _installed_file(name: str) -> tuple[pathlib.Path, bool] | None:
    """An installed module's source file and whether it is a package, found on disk: nothing is imported."""
    parts = name.split(".")
    try:
        spec = importlib.util.find_spec(parts[0])     # a top-level lookup runs no code
    except (ImportError, ValueError):
        return None
    if spec is None:
        return None
    if not spec.submodule_search_locations:
        origin = pathlib.Path(spec.origin or "")
        return (origin, False) if len(parts) == 1 and origin.suffix == ".py" else None
    for base in spec.submodule_search_locations:
        here = pathlib.Path(base).joinpath(*parts[1:])
        if (here / "__init__.py").is_file():
            return here / "__init__.py", True
        if here.with_suffix(".py").is_file():
            return here.with_suffix(".py"), False
    return None


def _module_level(path: pathlib.Path, module: str, package: bool) -> list[str]:
    """The imports an installed module runs when it is imported: its top-level statements only (an import under
    `try`, `if` or a function is the package's own choice), relative ones resolved against its package."""
    out = []
    for node in ast.parse(path.read_text(encoding="utf-8", errors="replace")).body:
        if isinstance(node, ast.Import):
            out += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = module if package else module.rpartition(".")[0]
                for _ in range(node.level - 1):
                    base = base.rpartition(".")[0]
                name = f"{base}.{node.module}" if node.module else base
            else:
                name = node.module
            out += [name] + [f"{name}.{a.name}" for a in node.names]
    return out


def reached(roots) -> dict[str, tuple[str, str]]:
    """{third-party top-level module: (the test file that reaches it, the file or module that imports it)}.

    Into an installed package too, as far as the modules first-party code names and what they import at their
    top level: `app` imports `starlette.middleware.sessions`, which imports `itsdangerous`, an optional extra of
    starlette's that its declared dependencies do not pull in."""
    found, seen = {}, set()
    queue = [("file", path, True, path.name) for path in roots]
    while queue:
        kind, ref, everywhere, root = queue.pop(0)
        if (kind, ref, everywhere) in seen:
            continue
        seen.add((kind, ref, everywhere))
        if kind == "file":
            names = _imports(ref, everywhere)
            via = ref.relative_to(REPO).as_posix() if ref.is_relative_to(REPO) else ref.name
        else:
            located = _installed_file(ref)
            if located is None:
                continue
            names, via = _module_level(located[0], ref, located[1]), ref
        for name in names:
            top = name.split(".")[0]
            if not top or top == "__future__" or top in sys.stdlib_module_names:
                continue
            if top in FIRST_PARTY or (TESTS / f"{top}.py").is_file():
                parts = name.split(".")
                for i in range(1, len(parts) + 1):
                    target = _first_party_file(".".join(parts[:i]))
                    if target:
                        queue.append(("file", target, False, root))
                continue
            found.setdefault(top, (root, via))
            if name in FEATURE_NEEDS:
                found.setdefault(FEATURE_NEEDS[name], (root, via))
            parts = name.split(".")
            for i in range(1, len(parts) + 1):        # each package on the way runs its __init__
                queue.append(("mod", ".".join(parts[:i]), False, root))
    return found


def _hermetic_suite() -> list[pathlib.Path]:
    return sorted(TESTS.glob("*.py"))


@functools.cache
def _suite_reach() -> dict[str, tuple[str, str]]:
    return reached(_hermetic_suite())


@functools.cache
def _ci_installs() -> dict[str, str]:
    return installed_modules(CI.read_text(encoding="utf-8"))


# ── the guard ─────────────────────────────────────────────────────────────────────────────────────────────────
def test_every_module_the_hermetic_suite_reaches_is_installed_by_its_ci_step():
    installed = _ci_installs()
    missing = {mod: where for mod, where in _suite_reach().items() if mod not in installed}
    assert missing == {}, (
        f"backend/tests reaches modules the {JOB} job does not install before {STEP!r}, so these fail in CI "
        f"(ModuleNotFoundError) and nowhere else. Add each to that job's install step, pinned as "
        f"backend/requirements.txt pins it:\n  "
        + "\n  ".join(f"{mod}: {test} reaches it through {via}" for mod, (test, via) in sorted(missing.items())))


def test_the_scan_sees_what_ci_measured():
    """The two the run named, through the routes it named, and one a test imports directly."""
    found = _suite_reach()
    assert found["alembic"] == ("test_concurrent_index_migrations.py", "backend/migrations/concurrent_index.py")
    # The run named test_regex_bound.py; asked of that file alone, so a test that sorts before it and also reaches
    # fastapi (L11's test_code_hash_keyed.py, through app.auth) does not move the answer.
    regex_bound = reached([TESTS / "test_regex_bound.py"])
    assert regex_bound["fastapi"][0] == "test_regex_bound.py" and regex_bound["fastapi"][1].startswith("backend/app/")
    assert found["fastapi"][1].startswith("backend/app/")
    assert found["yaml"][1].startswith("backend/tests/")
    # bcrypt through the walk, asked of that file alone: L36's test_l36_after_l35.py sorts before it and imports
    # app.routers.billing, which imports bcrypt, so the suite-wide answer names that file instead
    assert regex_bound["bcrypt"] == ("test_regex_bound.py", "backend/app/routers/admin_staff.py")
    # and the two the simulation found past them: a library's optional extra, and a feature's runtime check
    assert found["itsdangerous"] == ("test_regex_bound.py", "starlette.middleware.sessions")
    assert found["python_multipart"] == ("test_regex_bound.py", "backend/app/routers/account.py")


def test_the_install_parse_reads_the_job_as_written():
    """A pin, the editable SDK, and what each pulls in. (#577 · the docs builder's requirement file went with the
    sale-page guards to their own job, so `markdown` is no longer in this one.)"""
    installed = _ci_installs()
    assert {"pytest", "yaml", "pydantic", "sqlalchemy", "psycopg"} <= set(installed), sorted(installed)
    assert "markdown" not in installed, "sdk-and-chain installs the docs builder again; only sale-page-guards uses it"
    assert {"foxy_audit", "requests"} <= set(installed), "the editable SDK and its dependencies"
    # L73 (f6-security-holes.md, Amendment 2) · and its `security` add-on, read from the extra the step names
    assert "bandit" in installed, "the editable SDK's security add-on (Bandit)"
    assert {"pydantic_core", "dotenv"} <= set(installed), "a dependency of a named install"


def test_a_module_the_job_does_not_install_is_reported(tmp_path):
    """The reporting branch, on a test file built to trip it, and the install list without one of its pins."""
    probe = tmp_path / "test_probe.py"
    probe.write_text("def test_x():\n    import requests_toolbelt_not_installed\n", encoding="utf-8")
    assert "requests_toolbelt_not_installed" in reached([probe])
    without_alembic = re.sub(r" alembic==[^ \n]+", "", CI.read_text(encoding="utf-8"))
    assert "alembic" not in installed_modules(without_alembic)


def test_a_distribution_not_installed_here_names_the_install_that_brings_it(monkeypatch):
    """L73 rework 1 (f6-security-holes.md, Amendment 4, R5): in a venv without the SDK's add-on, the guard's failure
    said "install the backend's requirements", which does not bring Bandit. It names the SDK install the job makes,
    with its extras, as the job writes it."""
    real = metadata.distribution

    def missing_bandit(name):
        if _canon(name) == "bandit":
            raise metadata.PackageNotFoundError(name)
        return real(name)
    monkeypatch.setattr(metadata, "distribution", missing_bandit)
    with pytest.raises(pytest.fail.Exception) as failed:
        installed_modules(CI.read_text(encoding="utf-8"))
    said = str(failed.value)
    assert "the job installs bandit" in said and "backend's requirements" in said, said
    assert 'pip install -e "./sdk[security]"' in said, said
