"""L46 · #587 · the edge's tight sign-in zone counts only the steps that take a secret, a code or send mail.

`location /v1/auth/` (app.) and `location /admin/v1/auth/` (admin.) applied the tight zone, 10 r/s with a burst of 20,
to every route under them, and the dashboard reads any non-200 on `/v1/auth/me` as signed out: a page opening a few
tabs at once, or an office behind one address, could be signed out by its own reads. The owner (2026-11-03): narrow
it. The zone now keys on a map of method and path (`$foxy_prod_signin_key`), and nginx counts nothing for an empty
key, so the reads and the writes that take no secret meet only the per-address zone. Anything not named loose stays
tight, so a new route is counted until someone says otherwise. A zone's key cannot change under a running nginx
(the reload is refused while `nginx -t` and the reload's exit code both look fine), so the zone took a new name,
`foxy_prod_signin`; the old `foxy_prod_auth` is gone from this file. dev2's file is left alone (dev2 is going off).

READ (CI runs these): every auth route the routers declare is in exactly one of the two sets below, and the
template's map, evaluated the way nginx evaluates a map (exact strings first, then the regexes in order), puts each
where the set says. DRIVEN (never pulls; without Docker or IMAGE it skips, saying why, unless NGINX_DRIVEN_REQUIRED
is "1", in CI, which pulls IMAGE first, where it fails): the template's map, zones and its app. and admin. server
blocks in nginx 1.30.7, as tests/sale_page/test_l41_private_files.py serves its sites; nginx itself names each route's
key through a probe server, and a burst of 30 reads from one address meets no 429 where a burst of 30 sign-ins does.

L71 (#729, #647): the image moved from 1.28-alpine to 1.30.7, the version production runs since 2026-11-19, pinned by
its digest; CI pulls it (test_l71_nginx_driven.py holds the image, the pull and the flag).
"""
from __future__ import annotations

import ast
import http.client
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

from test_compose_proxy_trust import REPO, _locations, _nginx, _servers

TEMPLATE = "deploy/nginx-foxyaudit.conf"
ROUTERS = REPO / "backend" / "app" / "routers"
#: the staff API is mounted under /admin (app/main.py), so its routes reach nginx with that prefix
ADMIN_ROUTERS = {"auth_staff.py"}
KEY = "$foxy_prod_signin_key"
IMAGE = "nginx:1.30.7-alpine@sha256:caf4e1e032a20f9c3c5e28fc7f25ffd768ad8677b4975c54193075997b3a97e3"
APP_HOST, ADMIN_HOST = "app.foxyaudit.tech", "admin.foxyaudit.tech"

#: Counted by the tight zone: each takes a password, a code or a token, sends mail, or carries a provider's secret.
#: `sso/callback` is a GET that takes the IdP's code. `google/unlink` and the SSO connection's PUT and DELETE are not
#: in the owner's loose list, so they stay counted. L66 · so does the Company profile's grant (`profile-editor`): it
#: takes no secret (its step-up was granted before it), but nginx counts every route its map does not name.
STRICT = {
    "POST /v1/auth/login", "POST /v1/auth/google", "POST /v1/auth/google/unlink", "POST /v1/auth/mfa",
    "POST /v1/auth/forgot-password", "POST /v1/auth/reset-password", "POST /v1/auth/change-password",
    "POST /v1/auth/step-up/request", "POST /v1/auth/step-up/confirm", "POST /v1/auth/handoff",
    "POST /v1/auth/handoff/redeem", "POST /v1/auth/users", "POST /v1/auth/users/{}/resend-invite",
    "POST /v1/auth/mfa/enroll", "POST /v1/auth/mfa/enable", "POST /v1/auth/mfa/disable",
    "POST /v1/auth/sso/discover", "GET /v1/auth/sso/callback", "PUT /v1/auth/sso/connection",
    "DELETE /v1/auth/sso/connection", "POST /v1/auth/users/{}/profile-editor",
    "POST /admin/v1/auth/login", "POST /admin/v1/auth/mfa", "POST /admin/v1/auth/forgot-password",
    "POST /admin/v1/auth/reset-password", "POST /admin/v1/auth/change-password",
    "POST /admin/v1/auth/step-up/request", "POST /admin/v1/auth/step-up/confirm",
    "POST /admin/v1/auth/mfa/enable", "POST /admin/v1/auth/mfa/confirm", "POST /admin/v1/auth/mfa/disable",
}
#: The per-address zone only: every other GET, and the writes that take no secret (the owner's list, 2026-11-03).
LOOSE = {
    "GET /v1/auth/me", "GET /v1/auth/sessions", "GET /v1/auth/login-history", "GET /v1/auth/login-history/me",
    "GET /v1/auth/users", "GET /v1/auth/google/config", "GET /v1/auth/sso/pending", "GET /v1/auth/sso/connection",
    "GET /v1/auth/handoff-refusals", "POST /v1/auth/handoff-refusals/dismiss", "POST /v1/auth/logout",
    "POST /v1/auth/logout-all", "POST /v1/auth/sessions/{}/revoke", "POST /v1/auth/users/{}/disable",
    "POST /v1/auth/users/{}/enable", "POST /v1/auth/users/{}/role",
    "GET /admin/v1/auth/me", "GET /admin/v1/auth/preferences", "PUT /admin/v1/auth/preferences",
    "PUT /admin/v1/auth/profile", "GET /admin/v1/auth/activity", "GET /admin/v1/auth/sessions",
    "POST /admin/v1/auth/sessions/{}/revoke", "POST /admin/v1/auth/logout", "POST /admin/v1/auth/logout-all",
}


def declared_routes() -> set[str]:
    """`METHOD /path` for every auth route the routers declare, path parameters written `{}`."""
    out = set()
    for file in sorted(ROUTERS.glob("*.py")):
        for node in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for deco in node.decorator_list:
                if (isinstance(deco, ast.Call) and isinstance(deco.func, ast.Attribute)
                        and deco.func.attr in {"get", "post", "put", "patch", "delete"} and deco.args
                        and isinstance(deco.args[0], ast.Constant) and str(deco.args[0].value).startswith("/v1/auth/")):
                    path = re.sub(r"\{[^}]*\}", "{}", deco.args[0].value)
                    prefix = "/admin" if file.name in ADMIN_ROUTERS else ""
                    out.add(f"{deco.func.attr.upper()} {prefix}{path}")
    return out


def _sample(route: str) -> tuple[str, str]:
    method, path = route.split(" ", 1)
    return method, path.replace("{}", "4f1c2b9e-0d3a-4c55-9a77-1e2f3a4b5c6d")


def the_map() -> tuple[dict[str, str], list[tuple[re.Pattern, str]], str]:
    """The template's map for KEY as (exact entries, regex entries in order, default), quotes taken off."""
    maps = [kids for d, args, kids in _nginx(TEMPLATE) if d == "map" and args[1:] == [KEY]]
    assert len(maps) == 1, f"{TEMPLATE} has {len(maps)} maps for {KEY}"
    exact, regexes, default = {}, [], None
    for key, args, _ in maps[0]:
        key, value = key.strip('"'), args[0].strip('"')
        if key == "default":
            default = value
        elif key.startswith("~*"):
            regexes.append((re.compile(key[2:], re.I), value))
        elif key.startswith("~"):
            regexes.append((re.compile(key[1:]), value))
        else:
            exact[key] = value
    return exact, regexes, default


def key_for(method: str, path: str) -> str:
    """What nginx's map gives for `$request_method:$uri`: an exact entry, else the first regex that matches."""
    exact, regexes, default = the_map()
    subject = f"{method}:{path}"
    if subject in exact:
        return exact[subject]
    return next((value for rx, value in regexes if rx.search(subject)), default)


# ── read: what CI checks ──────────────────────────────────────────────────────

def test_every_auth_route_is_named_tight_or_loose_once():
    routes = declared_routes()
    assert len(routes) >= 50, f"the route scan found only {len(routes)}: it no longer reads the routers"
    assert not STRICT & LOOSE, sorted(STRICT & LOOSE)
    assert routes - STRICT - LOOSE == set(), f"routes in neither set (say which zone): {sorted(routes - STRICT - LOOSE)}"
    assert (STRICT | LOOSE) - routes == set(), f"named routes no router declares: {sorted((STRICT | LOOSE) - routes)}"


def test_the_signin_zone_keys_on_the_map_and_both_sign_in_locations_use_it():
    zones = {next(a for a in args if a.startswith("zone=")).split("=", 1)[1].split(":")[0]: args[0]
             for d, args, _ in _nginx(TEMPLATE) if d == "limit_req_zone"}
    assert zones.get("foxy_prod_signin") == KEY, zones
    assert "foxy_prod_auth" not in zones, "the old zone's name came back with a new key: nginx refuses that reload"
    servers = _servers(TEMPLATE)
    for host, loc in ((APP_HOST, "/v1/auth/"), (ADMIN_HOST, "/admin/v1/auth/")):
        kids = _locations(servers[host])[loc]
        limits = [dict(a.split("=", 1) for a in args if "=" in a)["zone"] for d, args, _ in kids if d == "limit_req"]
        assert limits == ["foxy_prod_ip", "foxy_prod_signin"], (host, loc, limits)


def test_the_map_counts_each_route_as_its_set_says():
    _, _, default = the_map()
    assert default == "$binary_remote_addr", "a route nobody named must be counted"
    wrong = [r for r in sorted(STRICT) if key_for(*_sample(r)) != "$binary_remote_addr"]
    wrong += [r for r in sorted(LOOSE) if key_for(*_sample(r)) != ""]
    assert not wrong, f"the map counts these the other way: {wrong}"


def test_a_head_or_preflight_is_loose_except_the_callback():
    for path in ("/v1/auth/me", "/admin/v1/auth/me", "/v1/auth/login"):
        assert key_for("OPTIONS", path) == "", path
    assert key_for("HEAD", "/v1/auth/me") == ""
    assert key_for("HEAD", "/v1/auth/sso/callback") == "$binary_remote_addr"


# ── driven: nginx 1.30 ────────────────────────────────────────────────────────

def _close(text: str, i: int) -> int:
    """Index just past the brace that closes the one opened before i."""
    depth = 1
    while depth:
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        i += 1
    return i


def _template_conf() -> str:
    """The template's map, its zone lines and its app. and admin. server blocks, byte for byte."""
    text = (REPO / TEMPLATE).read_text(encoding="utf-8")
    m = re.search(r"^map \"\$request_method:\$uri\" \$foxy_prod_signin_key \{", text, re.M)
    assert m, "the map is not in the template"
    parts = [text[m.start():_close(text, m.end())]]
    parts += re.findall(r"^limit_req_zone .*;$", text, re.M)
    for host in (APP_HOST, ADMIN_HOST):
        blocks = [text[b.start():_close(text, b.end())] for b in re.finditer(r"^server\s*\{", text, re.M)]
        blocks = [b for b in blocks if re.search(rf"^\s*server_name {re.escape(host)};", b, re.M)]
        assert len(blocks) == 1, host
        parts.append(blocks[0])
    return "\n\n".join(parts) + "\n"


def _docker(*args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def _send(port: int, host: str, method: str, path: str) -> tuple[int, bytes]:
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        c.request(method, path, body=b"{}" if method in {"POST", "PUT"} else None,
                  headers={"Host": host, "Content-Type": "application/json"})
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()


#: The probe answers with the key itself: nginx names it, not this file. `return` runs before any limit.
PROBE = 'server {\n    listen 81;\n    location / {\n        return 200 "[$foxy_prod_signin_key]";\n    }\n}\n'


def _absent(why: str) -> None:
    """L71 · #647 · CI pulls IMAGE before this suite and sets NGINX_DRIVEN_REQUIRED to "1": there a missing Docker or
    image is a failure. Elsewhere the driven tests skip, saying why."""
    if os.environ.get("NGINX_DRIVEN_REQUIRED") == "1":
        pytest.fail(f"{why} (NGINX_DRIVEN_REQUIRED is 1: CI pulls the image first, so this fails, not skips)")
    pytest.skip(why)


@pytest.fixture(scope="module")
def served():
    if not shutil.which("docker"):
        _absent(f"docker is not on PATH, so {IMAGE} cannot serve the template here")
    if _docker("info").returncode:
        _absent(f"Docker is not running, so {IMAGE} cannot serve the template here")
    if _docker("image", "inspect", IMAGE).returncode:
        _absent(f"the image {IMAGE} is not here, and this test never pulls one: docker pull {IMAGE}")
    name = f"foxy-l46-nginx-{os.getpid()}"
    with tempfile.TemporaryDirectory() as tmp:
        conf = Path(tmp) / "default.conf"
        conf.write_text(_template_conf() + "\n" + PROBE, encoding="utf-8", newline="\n")
        run = _docker("run", "-d", "--rm", "--name", name, "-p", "127.0.0.1::80", "-p", "127.0.0.1::81",
                      "-v", f"{conf}:/etc/nginx/conf.d/default.conf:ro", IMAGE)
        assert run.returncode == 0, run.stderr
        try:
            ports = {}
            for inner in (80, 81):
                out = _docker("port", name, f"{inner}/tcp").stdout.strip().splitlines()
                if not out:
                    pytest.fail("nginx refused the template: " + _docker("logs", name).stderr[-2000:])
                ports[inner] = int(out[0].rsplit(":", 1)[1])
            deadline = time.monotonic() + 30
            while True:
                try:
                    if _send(ports[81], "probe", "GET", "/")[0] == 200:
                        break
                except OSError:
                    pass
                if time.monotonic() > deadline:
                    pytest.fail("nginx did not answer in 30 s: " + _docker("logs", name).stderr[-2000:])
                time.sleep(0.2)
            yield ports
        finally:
            _docker("rm", "-f", name)


def test_nginx_itself_keys_each_route_as_its_set_says(served):
    """An empty key is `[]`; a counted one carries the four bytes of the client's address."""
    wrong = []
    for route in sorted(STRICT | LOOSE):
        method, path = _sample(route)
        status, body = _send(served[81], "probe", method, path)
        counted = status == 200 and len(body) > 2
        if counted != (route in STRICT):
            wrong.append((route, status, body))
    assert not wrong, wrong


def test_a_burst_of_reads_meets_no_429_and_a_burst_of_sign_ins_does(served):
    """30 at once from one address: the reads first (they must not spend anything), then the sign-ins. The upstream
    is absent in the container, so an answer that passed the limits is nginx's 502."""
    def burst(host, method, path):
        return [_send(served[80], host, method, path)[0] for _ in range(30)]

    for host, path in ((APP_HOST, "/v1/auth/me"), (ADMIN_HOST, "/admin/v1/auth/me")):
        codes = burst(host, "GET", path)
        assert 429 not in codes and set(codes) == {502}, (host, path, codes)
    for host, path in ((APP_HOST, "/v1/auth/login"), (ADMIN_HOST, "/admin/v1/auth/login")):
        codes = burst(host, "POST", path)
        assert 429 in codes, (host, path, codes)
