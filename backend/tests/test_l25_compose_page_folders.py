"""L25 · #608 · every stack serves the sign-in pages: the local compose mounts the page folders, as prod and dev2 do.

main.py reads each sign-in's own page (login.html) from the folder its app page is read from. Production and dev2
mount the two folders (`../foxy-dashboard:/site/foxy-dashboard`, `../foxy-adminpage:/site/foxy-adminpage`) and name the
app pages by FOXY_DASHBOARD_HTML and FOXY_ADMIN_HTML, so login.html is beside each. The local compose mounted the two
app files alone, into one /app folder, where both sign-in pages would have had one name and neither was there; it
mounts the folders now, as the others do (MAIN's amendment, item 7).

    python -m pytest backend/tests/test_l25_compose_page_folders.py -q
"""
from __future__ import annotations

import pathlib

import pytest
import yaml

REPO = pathlib.Path(__file__).resolve().parents[2]
FOLDERS = ("../foxy-dashboard:/site/foxy-dashboard:ro", "../foxy-adminpage:/site/foxy-adminpage:ro")
PAGES = {"FOXY_DASHBOARD_HTML": "/site/foxy-dashboard/foxy-audit-premium.html",
         "FOXY_ADMIN_HTML": "/site/foxy-adminpage/index.html"}


def _api(rel: str) -> dict:
    doc = yaml.safe_load((REPO / rel).read_text(encoding="utf-8"))
    services = doc["services"]
    name = "foxy-backend" if "foxy-backend" in services else next(
        n for n, s in services.items() if "uvicorn" in str(s.get("command", "")) or n in ("backend", "api"))
    return services[name]


def _env(service: dict) -> dict:
    env = service.get("environment") or []
    if isinstance(env, dict):
        return {k: str(v) for k, v in env.items()}
    return dict(item.split("=", 1) for item in env if "=" in item)


@pytest.mark.parametrize("rel", ["backend/docker-compose.yml", "deploy/docker-compose.prod.yml",
                                 "deploy/docker-compose.dev2.yml"])
def test_every_stack_mounts_the_page_folders_and_names_the_pages(rel):
    api = _api(rel)
    vols = [str(v) for v in api.get("volumes") or []]
    for folder in FOLDERS:
        assert folder in vols, f"{rel}: {folder} is not mounted, so a sign-in page beside its app page is not there"
    env = _env(api)
    for key, value in PAGES.items():
        assert env.get(key) == value, f"{rel}: {key} is {env.get(key)!r}"


def test_both_sign_in_pages_are_in_the_folders_mounted():
    for folder in ("foxy-dashboard", "foxy-adminpage"):
        assert (REPO / folder / "login.html").is_file(), f"{folder}/login.html is missing"


def test_each_app_page_is_found_only_by_its_setting_or_in_the_repo():
    """The code review of the whole branch: each sign-in is the login.html beside its app page, so a flat copy of
    both app pages in one folder (the old /app fallbacks, foxy-audit-premium.html and foxy-adminpage.html) would give
    the customer and the staff sign-in one file. The image copies backend/ alone and holds neither, so they never
    matched; every stack names the pages (FOXY_*_HTML), and development reads the repo."""
    import ast
    tree = ast.parse((REPO / "backend" / "app" / "main.py").read_text(encoding="utf-8"))
    for name, setting, page in (("_find_dashboard_html", "FOXY_DASHBOARD_HTML", ("foxy-dashboard", "foxy-audit-premium.html")),
                                ("_find_admin_html", "FOXY_ADMIN_HTML", ("foxy-adminpage", "index.html"))):
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
        cands = next(n.value for n in ast.walk(fn) if isinstance(n, ast.Assign)
                     and any(getattr(t, "id", "") == "candidates" for t in n.targets))
        # the list is [the setting] + [the repo's path]: every string in it, read as a whole
        strings = [c.value for c in ast.walk(cands) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
        joins = [c for c in ast.walk(cands) if isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "join"]
        assert setting in strings and len(joins) == 1, (name, strings)
        assert all(part in strings for part in page), (name, strings)
