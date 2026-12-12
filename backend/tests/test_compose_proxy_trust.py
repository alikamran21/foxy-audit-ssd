"""#426 (IriusRisk IR-17) · proxy-header trust needs a loopback-only port.

The backend runs uvicorn with `--proxy-headers --forwarded-allow-ips=<one peer>`,
so it believes the `X-Forwarded-For` that peer sends. That is what the rate-limit
keys, the traffic `ip_hash`, the admin IP allow-list and the staff chain's rows
read as the client's address. Two things keep it honest: the port is published on
loopback only (`127.0.0.1:8085:8000`), so the internet reaches the backend only
through the host's nginx; and (L46, below) the one trusted peer is the gateway
nginx arrives from, so a neighbour on the Docker network cannot name an address
either. Publish the same port as `8085:8000` and any client on the internet
arrives from that same gateway, so it could name its own IP, and the admin
allow-list with it.

Until this file that was a remembered invariant: a comment beside the port. This
parses every compose file in the repo as YAML, not by regex, and for every
service that trusts forwarded headers from anything but loopback it requires
every published port to be bound to loopback.

"Trusts" means either spelling uvicorn honours:
  * `--forwarded-allow-ips` in `command` or `entrypoint`, `=value` or two tokens;
  * the `FORWARDED_ALLOW_IPS` environment variable, which uvicorn reads when the
    flag is absent (uvicorn/config.py: `os.environ.get("FORWARDED_ALLOW_IPS",
    "127.0.0.1")`).
A value is loopback only if every comma-separated item is a loopback address or
network; `*`, a hostname or an unresolved `${VAR}` is not. `network_mode: host`
on a trusting service fails too: with no port mapping at all, uvicorn's own
`--host 0.0.0.0` is the published address.

Not covered: an image's own CMD (a service with no `command:` inherits it).
`backend/Dockerfile`'s CMD carries no proxy flag, and every uvicorn service in
the three compose files sets `command:` explicitly.

L46 · #485 · the loopback publish kept the internet out, not a neighbour. The
backend sits on `foxy-prod_default`, and L46's census (2026-11-03, foxy-extras
evidence/shots/l46/l46-census.log) found the Alibaba stack's backend and worker
on that network too: with `*` any of them could name its own address to the
API. uvicorn now trusts exactly the gateway nginx reaches the backend from
(`GATEWAY` below), prod and dev2 alike, and prod's compose declares no network,
because changing that shared network stops production (see the test).
"""

from __future__ import annotations

import ipaddress
import os
import re
import shlex
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]

_COMPOSE_NAME = re.compile(r"^(docker-)?compose(\.[\w-]+)*\.ya?ml$")
# Directories that are never part of the repo's own configuration.
_PRUNE = {".git", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache",
          ".ruff_cache", "graphify-out", "dist", "build"}
_FLAG = "--forwarded-allow-ips"
_ENV = "FORWARDED_ALLOW_IPS"

# The two files that run the backend behind a proxy today. Named so the guard
# cannot pass by parsing nothing: if discovery or the flag parser broke, these
# would drop out of the flagged set and the test that names them would fail.
_PROD = "deploy/docker-compose.prod.yml"
_DEV2 = "deploy/docker-compose.dev2.yml"


def compose_files() -> list[Path]:
    found = []
    for root, dirs, files in os.walk(REPO):
        dirs[:] = [d for d in dirs if d not in _PRUNE and not d.startswith(".venv")]
        found.extend(Path(root) / name for name in files if _COMPOSE_NAME.match(name))
    return sorted(found)


def _rel(path: Path) -> str:
    return path.relative_to(REPO).as_posix()


def _tokens(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return shlex.split(value)
    return [str(item) for item in value]


def _env(service: dict) -> dict:
    environment = service.get("environment") or {}
    if isinstance(environment, dict):
        return {str(k): "" if v is None else str(v) for k, v in environment.items()}
    out = {}
    for entry in environment:
        key, _, value = str(entry).partition("=")
        out[key] = value
    return out


def trust_values(service: dict) -> list[str]:
    """Every value this service passes to uvicorn's forwarded-IP trust."""
    values = []
    for field in ("entrypoint", "command"):
        tokens = _tokens(service.get(field))
        for index, token in enumerate(tokens):
            if token == _FLAG:
                values.append(tokens[index + 1] if index + 1 < len(tokens) else "")
            elif token.startswith(_FLAG + "="):
                values.append(token[len(_FLAG) + 1:])
    env = _env(service)
    if _ENV in env:
        values.append(env[_ENV])
    return values


def _is_loopback_trust(value: str) -> bool:
    items = [item.strip() for item in value.split(",")]
    try:
        return all(ipaddress.ip_network(item, strict=False).is_loopback for item in items)
    except ValueError:
        return False


def _host_ip(port) -> str | None:
    """The host address a port entry binds, or None for all interfaces."""
    if isinstance(port, dict):
        return port.get("host_ip")
    if isinstance(port, int):
        return None
    spec = str(port).split("/", 1)[0]
    parts = spec.rsplit(":", 2)
    if len(parts) < 3:
        return None
    return parts[0].strip("[]")


def _is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def violations(compose: dict) -> list[str]:
    """What breaks the rule, one line per offending port; empty when it holds."""
    found = []
    for name, service in (compose.get("services") or {}).items():
        service = service or {}
        trusted = [v for v in trust_values(service) if not _is_loopback_trust(v)]
        if not trusted:
            continue
        if service.get("network_mode") == "host":
            found.append(f"{name}: network_mode host beside forwarded-allow-ips={trusted}")
        for port in service.get("ports") or []:
            if not _is_loopback_host(_host_ip(port)):
                found.append(f"{name}: port {port!r} is not loopback-bound "
                             f"beside forwarded-allow-ips={trusted}")
    return found


def _load(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _trusting_services() -> set[tuple[str, str]]:
    out = set()
    for path in compose_files():
        for name, service in (_load(path).get("services") or {}).items():
            if any(not _is_loopback_trust(v) for v in trust_values(service or {})):
                out.add((_rel(path), name))
    return out


# ── the rule, on the real files ───────────────────────────────────────────────

def test_the_three_compose_files_are_found_and_parse():
    names = {_rel(path) for path in compose_files()}
    assert {_PROD, _DEV2, "backend/docker-compose.yml"} <= names, names
    for path in compose_files():
        assert isinstance(_load(path).get("services"), dict), _rel(path)


def test_the_guard_finds_the_flag_in_both_real_files():
    """So it cannot pass by matching nothing."""
    trusting = _trusting_services()
    assert (_PROD, "foxy-backend") in trusting
    assert (_DEV2, "foxy-backend") in trusting


def test_every_service_that_trusts_forwarded_headers_is_published_on_loopback_only():
    broken = {_rel(path): violations(_load(path)) for path in compose_files()}
    broken = {path: lines for path, lines in broken.items() if lines}
    assert not broken, (
        "A service trusts X-Forwarded-For from any peer but publishes a port "
        f"beyond loopback, so any client can spoof its own IP: {broken}")


# ── the rule, falsified ───────────────────────────────────────────────────────

def test_the_prod_file_with_its_host_ip_removed_fails():
    """The mutation #426 exists for: `127.0.0.1:8085:8000` becomes `8085:8000`."""
    text = (REPO / _PROD).read_text(encoding="utf-8")
    assert text.count('"127.0.0.1:8085:8000"') == 1
    mutated = yaml.safe_load(text.replace('"127.0.0.1:8085:8000"', '"8085:8000"'))
    assert violations(mutated) == [
        "foxy-backend: port '8085:8000' is not loopback-bound "
        f"beside forwarded-allow-ips=['{GATEWAY}']"]


# ── L46 · #485 · the trust is the one gateway nginx reaches the backend from ──

#: `foxy-prod_default`'s gateway on the VM, read by L46's census on 2026-11-03: userland-proxy is on, so nginx's
#: connection to 127.0.0.1:8085 reaches the backend from this address (uvicorn logged it). The network also carries
#: the Alibaba stack's backend and worker, which is why no other peer may name an address.
GATEWAY = "172.22.0.1"


def test_no_compose_file_trusts_every_peer():
    """`*` let any container on the shared network name its own address to the rate limits, the admin allow-list
    and the staff chain's rows."""
    found = {(_rel(path), name): values for path in compose_files()
             for name, service in (_load(path).get("services") or {}).items()
             if (values := trust_values(service or {}))
             and any(item.strip() == "*" for value in values for item in value.split(","))}
    assert not found, f"a service trusts forwarded headers from every peer: {found}"


def test_every_trust_names_exactly_one_address():
    """One peer, written out: not a network, not a list, not a `${VAR}` the deploy would have to get right."""
    for path in compose_files():
        for name, service in (_load(path).get("services") or {}).items():
            for value in trust_values(service or {}):
                if _is_loopback_trust(value):
                    continue
                try:
                    ipaddress.ip_address(value.strip())
                except ValueError:
                    raise AssertionError(f"{_rel(path)} {name} trusts {value!r}, not one address") from None


def test_prod_and_dev2_trust_the_gateway_nginx_reaches_them_from():
    """Both backends sit on `foxy-prod_default` (dev2 joins it as an external), so both are reached through its
    gateway."""
    for rel in (_PROD, _DEV2):
        service = _load(REPO / rel)["services"]["foxy-backend"]
        assert trust_values(service) == [GATEWAY], (rel, trust_values(service))


def test_prod_compose_declares_no_network():
    """The trust is the gateway Docker gave `foxy-prod_default`, a network this file does not declare. Declaring it
    (a subnet, a name, a second network for the backend) changes its config-hash, and Compose 2.40 then stops this
    project's containers, the database among them, and tries to remove a network the Alibaba stack still holds
    (memory note prod-network-is-shared-with-alibaba). Change the trust and the network together, with the owner,
    never one alone."""
    compose = _load(REPO / _PROD)
    assert "networks" not in compose, "prod's compose declares networks: read this test's docstring first"
    for name, service in compose["services"].items():
        assert not {"networks", "network_mode"} & set(service or {}), (
            f"{name} names a network: read this test's docstring first")


def _one(service: dict) -> dict:
    return {"services": {"api": service}}


def test_every_spelling_of_the_trust_is_seen():
    open_port = ["8085:8000"]
    for service in (
        {"command": "uvicorn app.main:app --forwarded-allow-ips=*", "ports": open_port},
        {"command": "uvicorn app.main:app --forwarded-allow-ips '*'", "ports": open_port},
        {"command": ["uvicorn", "app.main:app", "--forwarded-allow-ips", "*"],
         "ports": open_port},
        {"entrypoint": ["uvicorn", "--forwarded-allow-ips=10.0.0.0/8"], "ports": open_port},
        {"environment": {"FORWARDED_ALLOW_IPS": "*"}, "ports": open_port},
        {"environment": ["FORWARDED_ALLOW_IPS=127.0.0.1,10.1.2.3"], "ports": open_port},
        {"command": "uvicorn --forwarded-allow-ips=${TRUST}", "ports": open_port},
    ):
        assert violations(_one(service)), service


def test_every_spelling_of_an_open_port_is_seen():
    trusting = "uvicorn app.main:app --proxy-headers --forwarded-allow-ips=*"
    for port in ("8085:8000", 8000, "8000", "0.0.0.0:8085:8000", "8085:8000/tcp",
                 "${BIND:-127.0.0.1}:8085:8000",
                 {"target": 8000, "published": 8085},
                 {"target": 8000, "published": 8085, "host_ip": "0.0.0.0"}):
        assert violations(_one({"command": trusting, "ports": [port]})), port
    assert violations(_one({"command": trusting, "network_mode": "host"}))


def test_loopback_bindings_and_loopback_trust_pass():
    trusting = "uvicorn app.main:app --proxy-headers --forwarded-allow-ips=*"
    for port in ("127.0.0.1:8085:8000", "[::1]:8085:8000", "127.0.0.1::8000",
                 "127.0.0.1:8085:8000/tcp",
                 {"target": 8000, "published": 8085, "host_ip": "127.0.0.1"}):
        assert violations(_one({"command": trusting, "ports": [port]})) == [], port
    # no trust, or loopback-only trust: any port is the service's own business
    assert violations(_one({"command": "uvicorn app.main:app", "ports": ["8000:8000"]})) == []
    assert violations(_one({"command": "uvicorn --forwarded-allow-ips=127.0.0.1,::1",
                            "ports": ["8000:8000"]})) == []
    # trust with nothing published at all is internal-only, and fine
    assert violations(_one({"command": trusting})) == []


# ── #541 · the deploy files' headers describe the edge that runs ─────────────

def _header(rel: str) -> str:
    """The leading comment block of a file, its `#` marks taken off and its lines joined."""
    lines = []
    for line in (REPO / rel).read_text(encoding="utf-8").splitlines():
        if not line.startswith("#"):
            break
        lines.append(line.lstrip("#").strip())
    return " ".join(lines)


def test_the_prod_header_names_host_nginx_and_the_loopback_publish_not_caddy():
    """#541 · the header said Caddy was the only service with published ports and the backend sat on the compose
    network alone. Host nginx is the edge; Caddy is behind `profiles: ["edge"]` and never starts; the API publishes
    127.0.0.1:8085, and that loopback publish is why it may trust forwarded headers."""
    head = _header(_PROD)
    assert "Caddy is the only service" not in head, "the header still says Caddy is the edge"
    assert "host nginx" in head.lower() and "127.0.0.1:8085" in head, head
    services = yaml.safe_load((REPO / _PROD).read_text(encoding="utf-8"))["services"]
    assert services["caddy"].get("profiles") == ["edge"], "the header's 'never starts' depends on this profile"


def test_the_dev2_header_says_it_is_permanent_staging():
    """#541 · dev2 is permanent staging (cut-over decision D12); its header still said "REPO FREEZE ONLY" and listed
    what to delete at merge-back."""
    for rel in (_DEV2, "deploy/nginx-foxyaudit-dev2.conf"):
        head = _header(rel)
        for retired in ("REPO FREEZE", "MERGE-BACK", "DELETE"):
            assert retired not in head.upper(), f"{rel}'s header still says {retired!r}"
        assert "permanent staging" in head.lower(), (rel, head)


# ── #553 · rate limits at the edge, per client address ───────────────────────

_EDGE = {"deploy/nginx-foxyaudit.conf": "foxy_prod_", "deploy/nginx-foxyaudit-dev2.conf": "foxy_dev2_"}
_HEADERS = {("Host", "$host"), ("X-Forwarded-For", "$remote_addr"), ("X-Forwarded-Proto", "$scheme")}


def _nginx(rel: str) -> list:
    """The file as nested (directive, args, children-or-None) tuples: comments dropped, quoted strings kept whole."""
    text = "\n".join(re.sub(r"(^|\s)#.*$", "", line) for line in (REPO / rel).read_text(encoding="utf-8").splitlines())
    tokens = re.findall(r'"[^"]*"|[{};]|[^\s{};"]+', text)

    def block(i: int) -> tuple[list, int]:
        out, words = [], []
        while i < len(tokens):
            t = tokens[i]
            if t == ";":
                out.append((words[0], words[1:], None))
                words = []
            elif t == "{":
                children, i = block(i + 1)
                out.append((words[0], words[1:], children))
                words = []
            elif t == "}":
                return out, i
            else:
                words.append(t)
            i += 1
        return out, i

    return block(0)[0]


def _servers(rel: str) -> dict[str, list]:
    return {next(a for d, a, _ in kids if d == "server_name")[0]: kids
            for d, _, kids in _nginx(rel) if d == "server"}


#: Each edge file's tight sign-in zone. L46 · #587 · prod's is keyed on a map of method and path, and a zone's key
#: cannot change under a running nginx (the reload is refused, silently: memory note
#: nginx-zone-key-change-fails-reload-silently), so it took a new name. dev2's is left as it was (dev2 is off).
_SIGNIN = {"deploy/nginx-foxyaudit.conf": "signin", "deploy/nginx-foxyaudit-dev2.conf": "auth"}
_SIGNIN_KEY = {"deploy/nginx-foxyaudit.conf": "$foxy_prod_signin_key",
               "deploy/nginx-foxyaudit-dev2.conf": "$binary_remote_addr"}


def _zones(rel: str) -> dict[str, tuple[str, str]]:
    """`{zone name: (key, rate)}` for the file's top-level limit_req_zone lines."""
    out = {}
    for d, args, _ in _nginx(rel):
        if d == "limit_req_zone":
            name = next(a for a in args if a.startswith("zone=")).split("=", 1)[1].split(":")[0]
            assert name not in out, f"{rel} defines {name} twice"
            out[name] = (args[0], next(a for a in args if a.startswith("rate=")).split("=", 1)[1])
    return out


def _limits(kids: list) -> dict[str, dict]:
    """`{zone: options}` for the limit_req lines of one location."""
    out = {}
    for d, args, _ in kids:
        if d == "limit_req":
            opts = dict(a.split("=", 1) if "=" in a else (a, True) for a in args)
            out[opts["zone"]] = opts
    return out


def _locations(server: list) -> dict[str, list]:
    return {" ".join(args): kids for d, args, kids in server if d == "location"}


def test_each_edge_file_defines_its_own_prefixed_zones() -> None:
    """#553 · limit_req_zone lives in nginx's http context, which these files share with every other vhost on the VM:
    two zones with one name fail `nginx -t`. So each stack's zones carry its prefix, keyed on the client address."""
    seen = set()
    for rel, prefix in _EDGE.items():
        zones = _zones(rel)
        signin = prefix + _SIGNIN[rel]
        assert set(zones) == {prefix + "ip", signin, prefix + "proof"}, (rel, sorted(zones))
        assert zones.pop(signin)[0] == _SIGNIN_KEY[rel], (rel, signin)
        assert all(key == "$binary_remote_addr" for key, _ in zones.values()), zones
        assert not seen & set(zones), f"{rel} reuses a zone name another file defines"
        seen |= set(zones)
        for d, _, _ in _nginx(rel):
            assert d not in ("limit_req", "limit_req_status"), (
                f"{rel} sets {d} at the http level, which changes every other tenant's vhost too")


def test_every_proxied_location_is_limited_per_address_and_answers_429() -> None:
    """#553 (the owner: option b) · a general per-address zone on every proxied path, and a 429 the SDK retries
    (any non-2xx goes to spool.retry, rows kept), never nginx's default 503."""
    checked = 0
    for rel, prefix in _EDGE.items():
        for name, server in _servers(rel).items():
            proxied = {loc: kids for loc, kids in _locations(server).items()
                       if any(d == "proxy_pass" for d, _, _ in kids)}
            if not proxied:
                continue
            assert ("limit_req_status", ["429"], None) in server, f"{rel} {name} answers a spent limit with 503"
            for loc, kids in proxied.items():
                assert prefix + "ip" in _limits(kids), f"{rel} {name} location {loc} has no per-address limit"
                checked += 1
    assert checked >= 4, "the parser found almost no proxied location; it no longer reads the files"


def test_sign_in_and_proof_routes_carry_their_tight_zones() -> None:
    """#553 · tight on the customer and staff sign-in paths, and on /v1/passport and /v1/verify, as the register asked;
    each also keeps the general zone, since a location's own limit_req lines replace the ones it would inherit."""
    for rel, prefix in _EDGE.items():
        servers = _servers(rel)
        app = _locations(next(s for n, s in servers.items() if n.startswith("app")))
        admin = _locations(next(s for n, s in servers.items() if n.startswith("admin")))
        wanted = [(app, "/v1/auth/", _SIGNIN[rel]), (app, "/v1/passport", "proof"), (app, "/v1/verify", "proof"),
                  (admin, "/admin/v1/auth/", _SIGNIN[rel])]
        for locs, path, zone in wanted:
            assert path in locs, f"{rel} has no location {path}"
            assert {prefix + "ip", prefix + zone} <= set(_limits(locs[path])), (rel, path, _limits(locs[path]))


def test_every_proxied_location_overwrites_the_forwarded_headers() -> None:
    """The new locations proxy too, and the backend trusts X-Forwarded-For for its own rate-limit keys, the traffic
    ip_hash and the admin allow-list: each one overwrites it with the client's address, never appends."""
    for rel in _EDGE:
        for name, server in _servers(rel).items():
            for loc, kids in _locations(server).items():
                if any(d == "proxy_pass" for d, _, _ in kids):
                    headers = {tuple(a) for d, a, _ in kids if d == "proxy_set_header"}
                    assert _HEADERS <= headers, f"{rel} {name} {loc}: {sorted(headers)}"


def _per_minute(rate: str) -> int:
    m = re.fullmatch(r"(\d+)r/([sm])", rate)
    assert m, rate
    return int(m[1]) * (60 if m[2] == "s" else 1)


def test_the_general_zone_sits_well_above_the_app_s_own_ingest_limit() -> None:
    """#553 · ingest must never lose events to the edge. The SDK posts at most 10 events a request and retries every
    non-2xx from its spool, and the app caps ingest per key (routers/logs.py, `ingest_batch`). The general zone admits
    at least ten keys at that cap from one address, so the app's own limit is the one an SDK meets."""
    logs = (REPO / "backend" / "app" / "routers" / "logs.py").read_text(encoding="utf-8")
    m = re.search(r'@router\.post\("/v1/logs/batch"[^\n]*\n@limiter\.limit\("(\d+)/minute"\)\ndef ingest_batch', logs)
    assert m, "the ingest route's own limit moved; re-read it before sizing the edge"
    for rel, prefix in _EDGE.items():
        _, rate = _zones(rel)[prefix + "ip"]
        assert _per_minute(rate) >= 10 * int(m[1]), f"{rel}'s {prefix}ip ({rate}) is under ten keys at {m[1]}/minute"


def test_the_caddyfile_says_it_carries_no_limiter() -> None:
    """Stock Caddy has no rate limiter (it needs a plugin), and Caddy never runs; the file says so rather than
    looking like an edge without limits."""
    assert "#553" in (REPO / "deploy" / "Caddyfile").read_text(encoding="utf-8")
