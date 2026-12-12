"""#507 · the backend's own descriptions say what the code does.

`backend/README.md` listed `POST /v1/logs` (ingest is `POST /v1/logs/batch`), a background "Gemini", an HTML Passport,
a Bearer key on every route but one and judges that "receive hashes" (since #393 none does). `worker.py` called itself
a "Durable Gemini grading worker", `main.py` listed a few of each site's endpoints, `routers/billing.py` described only
the Stripe webhook, and `dataset/build_dataset.py` counted 35 probes and 21 identifier cases. Each check below takes its
answer from the code (the routes from the routers' decorators and the sites' router tuples in `main.py`, the providers
from `judge_routing.JUDGE_PROVIDERS`, the counts from the data files), so a description that falls behind fails here.
Hermetic: it parses files and imports nothing from the repo.
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
APP = BACKEND / "app"
DATASET = BACKEND.parent / "dataset"
README = (BACKEND / "README.md").read_text(encoding="utf-8")
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")


def _tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"))


def _site_routers() -> dict[str, tuple[str, ...]]:
    """{"customer_api": (module, ...), "admin_api": (...)} from main.py's `for _r in (...): <site>.include_router` loops."""
    sites = {}
    for node in ast.walk(_tree(APP / "main.py")):
        if isinstance(node, ast.For) and isinstance(node.iter, ast.Tuple):
            calls = [c for c in ast.walk(node) if isinstance(c, ast.Call)
                     and getattr(c.func, "attr", None) == "include_router"]
            if calls:
                sites[calls[0].func.value.id] = tuple(e.id for e in node.iter.elts)
    return sites


def _decorated(tree: ast.Module, owner: str) -> set[tuple[str, str]]:
    found = set()
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in fn.decorator_list:
                if (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute)
                        and d.func.attr.upper() in METHODS and getattr(d.func.value, "id", None) == owner
                        and d.args and isinstance(d.args[0], ast.Constant)):
                    found.add((d.func.attr.upper(), d.args[0].value))
    return found


def _routes() -> set[tuple[str, str]]:
    """Every (METHOD, path) the backend serves: the customer site's at its path, the admin site's under /admin."""
    sites = _site_routers()
    routes = _decorated(_tree(APP / "main.py"), "customer_api")
    routes |= {(m, "/admin" + p) for m, p in _decorated(_tree(APP / "main.py"), "admin_api")}
    for site, prefix in (("customer_api", ""), ("admin_api", "/admin")):
        for module in sites[site]:
            routes |= {(m, prefix + p) for m, p in _decorated(_tree(APP / "routers" / f"{module}.py"), "router")}
    return routes


def _served(method: str | None, path: str, routes: set[tuple[str, str]]) -> bool:
    if path.endswith("/*"):
        return any(p.startswith(path[:-1]) and method in (None, m) for m, p in routes)
    return any(p == path and method in (None, m) for m, p in routes)


def _docstring(path: Path) -> str:
    return ast.get_docstring(_tree(path)) or ""


def test_the_route_scan_sees_both_sites():
    """The control: the scan finds routes on both sites, so an empty inventory cannot pass the tests below."""
    routes = _routes()
    for route in (("POST", "/v1/logs/batch"), ("GET", "/v1/verify/hash/{chain_hash}"), ("GET", "/dashboard"),
                  ("POST", "/admin/v1/auth/login"), ("GET", "/admin/v1/health")):
        assert route in routes, f"the scan no longer sees {route}"
    assert ("POST", "/v1/logs") not in routes


def test_every_route_the_readme_names_is_served():
    routes = _routes()
    named = re.findall(r"^\|\s*(GET|POST|PUT|PATCH|DELETE)\s*\|\s*`([^`]+)`", README, re.M)
    named += re.findall(r"`(GET|POST|PUT|PATCH|DELETE) (/[^`\s]+)`", README)
    bare = [p for p in re.findall(r"`(/(?:admin/)?v1/[^`\s]*)`", README)]
    assert named, "the README names no route; the scan below would pass on nothing"
    missing = [f"{m} {p}" for m, p in named if not _served(m, p, routes)]
    missing += [p for p in bare if not _served(None, p, routes)]
    assert not missing, f"backend/README.md names routes the backend does not serve: {missing}"


def _judge_providers() -> tuple[str, ...]:
    for node in _tree(APP / "judge_routing.py").body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "JUDGE_PROVIDERS" for t in node.targets):
            return tuple(e.value for e in node.value.elts)
    raise AssertionError("judge_routing.JUDGE_PROVIDERS is gone")


def test_the_readme_names_every_judge_and_gives_none_a_hash():
    text = README.lower()
    providers = _judge_providers()
    assert providers, "no judge providers read"
    absent = [p for p in providers if p not in text]
    assert not absent, f"backend/README.md never names the judge(s) {absent}"
    # #393: content_blind_meta keeps the commitments out of every judge's payload.
    assert not re.search(r"receives?\s+(the\s+)?hashes", text), "the README says a judge receives hashes (#393)"


def test_the_readme_describes_the_passport_and_auth_as_they_are():
    assert "HTML report" not in README, "the Passport is a PDF (routers/passport.py answers application/pdf)"
    assert "PDF" in README
    assert "All endpoints except" not in README, (
        "the dashboard's routes take a session cookie and the public forms take neither; no one rule covers them")


def test_main_names_every_router_each_site_mounts():
    doc = _docstring(APP / "main.py")
    for site, modules in _site_routers().items():
        assert site in doc, f"main.py's docstring does not name {site}"
        absent = [m for m in modules if not re.search(rf"\b{m}\b", doc)]
        assert not absent, f"main.py's docstring leaves out {site}'s routers {absent}"
    routes = _routes()
    stale = [f"{m} {p}" for m, p in re.findall(r"\b(GET|POST|PUT|PATCH|DELETE)\s+(/[^\s,;)]+)", doc)
             if not _served(m, p, routes)]
    assert not stale, f"main.py's docstring names routes the backend does not serve: {stale}"


def test_billing_describes_every_route_it_declares():
    doc = _docstring(APP / "routers" / "billing.py")
    declared = _decorated(_tree(APP / "routers" / "billing.py"), "router")
    assert len(declared) >= 10, f"the scan reads only {len(declared)} billing routes"
    absent = sorted(f"{m} {p}" for m, p in declared if not re.search(rf"\b{m}\s+{re.escape(p)}(?=\s|$)", doc))
    assert not absent, f"routers/billing.py's docstring leaves out {absent}"


def test_the_worker_names_every_judge_it_can_call():
    doc = _docstring(APP / "worker.py")
    assert not doc.startswith("Durable Gemini"), "the worker grades with whichever judge the workspace routes to"
    absent = [p for p in _judge_providers() if p not in doc.lower()]
    assert not absent, f"worker.py's docstring never names {absent}"


def _rows(name: str) -> int:
    return sum(1 for line in (DATASET / name).read_text(encoding="utf-8").splitlines() if line.strip())


def test_the_dataset_builder_counts_what_the_files_hold():
    tree = _tree(DATASET / "build_dataset.py")
    docs = {fn.name: ast.get_docstring(fn) or "" for fn in ast.walk(tree) if isinstance(fn, ast.FunctionDef)}
    for function, pattern, data in (("build_guard_probes", r"The (\d+) sector probes", "guard_probes.jsonl"),
                                    ("build_identifier_corpus", r"The (\d+) INDIVIDUALLY asserted identifier cases",
                                     "identifier_corpus.jsonl")):
        found = re.findall(pattern, docs[function])
        assert len(found) == 1, f"build_dataset.{function}'s docstring: {len(found)} matches of {pattern!r}"
        assert int(found[0]) == _rows(data), (
            f"build_dataset.{function} says {found[0]}; dataset/{data} holds {_rows(data)}")
