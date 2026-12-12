"""Every payment setting must actually reach the container.

WRITTEN BY MAIN AT THE DEPLOYMENT GATE, not by an executor.

`deploy/docker-compose.prod.yml` declares an explicit `environment:` block, which
is an ALLOWLIST: a variable sitting in `deploy/.env` that is not named there never
reaches the process. Nothing enforced the two staying in step.

M2 added five `paddle_*` settings to `config.py` and to neither file. The owner
filled in `deploy/.env` correctly, deployed, and got a healthy backend with zero
Paddle configuration — an upgrade page listing no plans and a checkout that could
not be created. `printenv | grep -c PADDLE_` inside the container returned 0.

The failure mode is what makes it worth a guard: everything reports success. The
build succeeds, `/health/ready` is green, the settings all hold their defaults,
and the only symptom is a feature quietly behaving as though it were switched off.

Scoped to NAMED CLASSES rather than every field in `Settings`, because plenty of
settings are deliberately container-side defaults and a guard that demands all of
them would be noise. A class earns a place here when its absence is
indistinguishable from "not configured yet".

⚠ #326 ADDED THE SECOND CLASS, AND IT FAILED WORSE THAN THE FIRST. The M2 payment
settings reached no container and the symptom was a checkout that could not be
created — visible to whoever tried to buy. `GEMINI_FAIL_CLOSED` reached no
container either, and there was no symptom at all: the switch that decides what
ALL THREE judges do when they cannot be reached simply stayed at its default in
every containerised deployment, and an operator who set it in `deploy/.env` and
saw a green `/health/ready` had no way to learn otherwise. It was absent from
every compose `environment:` block and from `deploy/.env.example`, present only in
`backend/.env.example` under a name that described one of the three providers.

⚠ AND THE SWEEP IS OVER EVERY COMPOSE FILE, NOT ONE. `_COMPOSE` used to be
`deploy/docker-compose.prod.yml` alone. `backend/docker-compose.yml` — the local
stack the README tells a judge to run — is where `23cddea` dropped the Qwen keys
and `d39513c` had to put them back, so a guard blind to it is a guard blind to the
file that has actually broken this way twice.

⚠ AND PER SERVICE, NOT PER FILE — #348.2. The first version of this guard grepped
each compose file WHOLE, so a variable present in `foxy-backend` and missing from
`foxy-worker` passed. That is not a hypothetical: it is `23cddea`'s exact shape,
the regression this file's docstring already cites as the reason for widening the
sweep, and the guard was blind to it. Measured on 2026-09-09 by deleting
`JUDGE_FAIL_CLOSED` from `foxy-worker` alone in the prod compose — 8 passed. The
parse is now `yaml.safe_load` per service, and **the worker is the service that
grades**, so a judge setting that reaches only the API reaches nothing that uses
it.

⚠ THE TWO CLASSES ARE SCOPED TO DIFFERENT SERVICES, MEASURED, NOT ASSUMED. Judge
settings are required in BOTH app services; payment settings are required in the
API service ONLY, because `foxy-worker` legitimately carries none of them
(checkout is not something the grader does) and a guard demanding them there
would fail on correct configuration. The old whole-file grep could not express
that distinction — it passed either way, for the wrong reason.

L52 · C · ONE EXCEPTION, AND ONLY TWO NAMES. The worker cancels the subscription
a refund paid for (foxy-extras plans/paddle-live.md, Amendment 1), so
`PADDLE_API_KEY` and `PADDLE_ENV` reach `foxy-worker` in both `deploy/` files,
and no other Paddle setting does: the key lives in one more container, and only
what the cancel reads goes with it.
"""
from __future__ import annotations

import pathlib
import re

import pytest
import yaml

from app.config import Settings

_REPO = pathlib.Path(__file__).resolve().parents[3]
_ENV_EXAMPLE = _REPO / "deploy" / ".env.example"

#: Every compose file that runs the backend. All three are allowlists.
_COMPOSE_FILES = (
    _REPO / "deploy" / "docker-compose.prod.yml",
    _REPO / "deploy" / "docker-compose.dev2.yml",
    _REPO / "backend" / "docker-compose.yml",
)
#: The one the `.env.example` assertions are about — `backend/docker-compose.yml`
#: is documented by `backend/.env.example`, which is a different file.
_COMPOSE = _COMPOSE_FILES[0]

#: The prefixes whose absence looks exactly like "the owner has not set this up".
_PAYMENT_PREFIXES = ("paddle_", "stripe_")

#: #326 · settings that decide judge BEHAVIOUR, as opposed to which key or model
#: is used. A missing key is loud — grading falls back to the deterministic rules
#: and the Passport says so on its own face. A missing behaviour switch is
#: silent: the deployment runs the default and reports success.
#:
#: Matched by suffix rather than by an enumerated list, so the next
#: `*_fail_closed` or `*_fail_open` added to config.py is guarded on the day it
#: is added rather than on the day someone remembers this file.
_JUDGE_BEHAVIOUR_SUFFIXES = ("_fail_closed", "_fail_open")

#: #325 · THE THIRD CLASS: which provider, with which key, model and timeout.
#: The guard's own criterion — "absence is indistinguishable from not configured
#: yet" — selected these from the day the file was written, and the prefix list
#: never caught up: `23cddea` dropped the Qwen keys from the local compose and
#: the agentic judge answered `evaluator_unavailable` forever, with every test
#: green (`d39513c`). Required in BOTH app services: the worker grades, the API
#: answers `/health/ready` and the provider-probe routes.
_PROVIDER_PREFIXES = ("gemini_", "openai_", "qwen_")

#: ⚠ THE PINNED SHORTFALL, NOT AN EXCUSE. Measured 2026-09-20 at dd7df85:
#: `GEMINI_TIMEOUT` was in no compose allowlist at all (while OPENAI_TIMEOUT and
#: QWEN_TIMEOUT were in every one — an asymmetry nobody chose), and
#: `GEMINI_MODEL` was missing from the local stack only. The gap was written
#: down here, by variable and by file, so the test below fails in BOTH
#: directions: a new gap, or an entry here the files no longer justify.
#: #376 closed it (four one-line edits) and emptied the dict; it stays, empty,
#: so the next shortfall has a place to be pinned rather than excused.
_PROVIDER_SHORTFALL: dict[str, frozenset[str]] = {}
#: …and the same for deploy/.env.example. Empty since #376.
_PROVIDER_UNDOCUMENTED: frozenset[str] = frozenset()

#: #376 · THE FOURTH CLASS: the no-card judge evaluation offer. config.py says
#: "keep JUDGE_OFFER_CODE only in the deployment secret store" — so it is meant
#: to be set per deployment — and a blank code disables redemption, so five
#: settings that reached no container meant an offer that was silently off in
#: every containerised deployment while the landing page still sent visitors to
#: `?offer=CODE`. The guard's own criterion, exactly. API service only, like
#: payments: redemption is a billing route and the worker never touches it.
#: Required in the two `deploy/` files; `backend/docker-compose.yml` is the
#: local stack and carries no billing configuration at all (no PADDLE_* either).
_OFFER_PREFIXES = ("judge_offer_",)

#: #361 · THE FIFTH CLASS: the peppers. `API_KEY_PEPPER` (API keys, traffic hashes)
#: and `DEVICE_PEPPER` (the new-device fingerprint). A pepper that reaches one
#: app service and not the other hashes the same input to two different values
#: on two containers; a fingerprint pepper missing from every container falls
#: back to API_KEY_PEPPER silently and the two secrets can never rotate apart.
#: Suffix-matched, so the next `*_pepper` is guarded the day it is added.
_PEPPER_SUFFIXES = ("_pepper",)
_OFFER_COMPOSE_FILES = _COMPOSE_FILES[:2]


def _settings_named(predicate) -> set[str]:
    """Every Settings field matching `predicate`, as its ENV_VAR name."""
    return {name.upper() for name in Settings.model_fields if predicate(name)}


def _payment_settings() -> set[str]:
    return _settings_named(lambda n: n.startswith(_PAYMENT_PREFIXES))


def _judge_behaviour_settings() -> set[str]:
    return _settings_named(lambda n: n.endswith(_JUDGE_BEHAVIOUR_SUFFIXES))


def _provider_settings() -> set[str]:
    return _settings_named(lambda n: n.startswith(_PROVIDER_PREFIXES))


def _pepper_settings() -> set[str]:
    return _settings_named(lambda n: n.endswith(_PEPPER_SUFFIXES))


def _compose_id(path) -> str:
    return path.parent.name + "/" + path.name


#: How an app service is recognised: by the process it runs, not by its name. A
#: renamed service still has to be swept; `foxy-migrate` (alembic) and
#: `foxy-seed` (a one-shot script) neither serve nor grade and need neither class.
_API_COMMAND = "app.main:app"
_WORKER_COMMAND = "app.worker_main"


def _service_env(service: dict) -> set[str]:
    """The variable NAMES one service's `environment:` block admits.

    Both compose spellings appear in these files: a list of `- FOO=${FOO:-}`
    strings (every app service) and a mapping of `FOO: ${FOO}` (the `db` ones).
    """
    env = service.get("environment") or []
    if isinstance(env, dict):
        return set(env)
    return {entry.split("=", 1)[0].strip() for entry in env if "=" in str(entry)}


def _app_services(path) -> dict[str, set[str]]:
    """`{service name: declared variable names}` for the services running the app."""
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    out = {}
    for name, service in (doc.get("services") or {}).items():
        command = str(service.get("command") or "")
        if _API_COMMAND in command or _WORKER_COMMAND in command:
            out[name] = _service_env(service)
    return out


def _api_services(path) -> dict[str, set[str]]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return {name: _service_env(service)
            for name, service in (doc.get("services") or {}).items()
            if _API_COMMAND in str(service.get("command") or "")}


def _declared_in(path) -> set[str]:
    """Every name any service in the file admits — the union, for the parse check.

    ⚠ NOT what the class assertions use any more (#348.2): a union cannot tell
    "in both app services" from "in one of them", which is the whole defect.
    """
    text = path.read_text(encoding="utf-8")
    # `- FOO=${FOO:-}` — the name to the LEFT of the '=' is what the container sees.
    return set(re.findall(r"^\s*-\s+([A-Z_][A-Z0-9_]*)=", text, re.M))


def _declared_in_compose() -> set[str]:
    return _declared_in(_COMPOSE)


def test_every_payment_setting_is_passed_into_the_container() -> None:
    """Per SERVICE, and the API service is the one that creates a checkout."""
    services = _api_services(_COMPOSE)
    assert services, f"no API service found in {_COMPOSE.name} — parse looks wrong"
    for name, declared in services.items():
        missing = sorted(_payment_settings() - declared)
        assert not missing, (
            "these payment settings exist in config.py but are NOT in "
            f"{_COMPOSE.name}'s `{name}` environment allowlist, so a filled-in "
            "deploy/.env cannot reach the backend and the feature silently "
            f"behaves as unconfigured: {missing}"
        )


def test_every_payment_setting_is_documented_in_env_example() -> None:
    """An operator cannot set a variable nobody told them about."""
    documented = set(re.findall(r"^([A-Z_][A-Z0-9_]*)=",
                                _ENV_EXAMPLE.read_text(encoding="utf-8"), re.M))
    missing = sorted(_payment_settings() - documented)
    assert not missing, (
        "these payment settings are undocumented in deploy/.env.example, so an "
        f"operator has no way to know they exist: {missing}"
    )


# ── #326 · the judge-behaviour class ────────────────────────────────────────

def test_there_is_a_judge_behaviour_setting_to_guard() -> None:
    """The two tests below are set differences, and an empty left-hand side
    passes them without reading anything. `judge_fail_closed` is that side."""
    found = _judge_behaviour_settings()
    assert found, ("no Settings field matches the judge-behaviour suffixes — "
                   "either the field was renamed out of the class or the class "
                   "is now guarding nothing")
    assert "JUDGE_FAIL_CLOSED" in found


@pytest.mark.parametrize("compose", _COMPOSE_FILES,
                         ids=[p.parent.name + "/" + p.name for p in _COMPOSE_FILES])
def test_every_judge_behaviour_setting_reaches_every_container(compose) -> None:
    """⚠ EVERY compose file AND EVERY APP SERVICE IN IT. A switch reachable on one
    deployment and not another is the same defect with a smaller blast radius —
    and a switch that reaches the API but not the worker is worse than that, since
    the worker is what grades (#348.2)."""
    services = _app_services(compose)
    assert len(services) >= 2, (
        f"{compose.name}: expected an API and a worker service, found "
        f"{sorted(services)} — the parse or the service commands changed")
    for name, declared in services.items():
        assert len(declared) > 5, (
            f"{compose.name} `{name}` parse looks wrong — {len(declared)} vars")
        missing = sorted(_judge_behaviour_settings() - declared)
        assert not missing, (
            f"these judge settings exist in config.py but are NOT in "
            f"{compose.name}'s `{name}` environment allowlist, so they cannot be "
            f"set for that container at all and it silently runs the default when "
            f"the judge cannot be reached: {missing}")


def test_every_judge_behaviour_setting_is_documented_in_env_example() -> None:
    """A switch nobody was told about is a switch nobody turns on — which is how
    this one spent its whole life at its default."""
    documented = set(re.findall(r"^([A-Z_][A-Z0-9_]*)=",
                                _ENV_EXAMPLE.read_text(encoding="utf-8"), re.M))
    missing = sorted(_judge_behaviour_settings() - documented)
    assert not missing, (
        "these judge settings are undocumented in deploy/.env.example: "
        f"{missing}")


# ── #361 · the pepper class ─────────────────────────────────────
def test_there_is_a_pepper_setting_to_guard() -> None:
    found = _pepper_settings()
    assert {"API_KEY_PEPPER", "DEVICE_PEPPER"} <= found, found


@pytest.mark.parametrize("compose", _COMPOSE_FILES, ids=_compose_id)
def test_every_pepper_reaches_every_container(compose) -> None:
    """Both app services of all three files: the API fingerprints at sign-in,
    and a pepper present on one container and absent from its sibling is the
    #326 shape (`JUDGE_FAIL_CLOSED` reached no container for a year)."""
    for name, declared in _app_services(compose).items():
        missing = sorted(_pepper_settings() - declared)
        assert not missing, (
            f"{compose.name} `{name}` does not pass {missing}; the container "
            "runs the fallback and nobody is told")


def test_every_pepper_is_documented_in_env_example() -> None:
    documented = set(re.findall(r"^([A-Z_][A-Z0-9_]*)=",
                                _ENV_EXAMPLE.read_text(encoding="utf-8"), re.M))
    missing = sorted(_pepper_settings() - documented)
    assert not missing, f"undocumented in deploy/.env.example: {missing}"


# ── #563 · the billing switches ─────────────────────────────────────────────
#: config.py calls two of these "a kill switch ... no deploy required", and none
#: reached a container: no compose `environment:` list named them, so a value in
#: deploy/.env did nothing, the switches could not be thrown in an incident, and
#: the card gate could not be armed in production at all. Named, not matched by
#: affix: they share none. Both app services: the API locks and answers
#: /v1/billing/access, the worker's trial-notice sweep reads the notice days.
_BILLING_SWITCHES = (
    "require_card_on_file", "card_gate_grandfather_before", "subscription_lock_enabled",
    "subscription_past_due_grace_days", "billing_change_notice_days", "first_run_tutorial_enabled",
)


def _config_default(field: str) -> str:
    """config.py's default, spelled as a compose default or a dotenv value."""
    value = Settings.model_fields[field].default
    return str(value).lower() if isinstance(value, bool) else str(value)


def _compose_defaults(service: dict) -> dict[str, str]:
    """`{NAME: default}` for every `- NAME=${NAME:-default}` entry of one service."""
    out = {}
    for entry in service.get("environment") or []:
        name, _, value = str(entry).partition("=")
        m = re.fullmatch(r"\$\{(\w+):-(.*)\}", value.strip())
        if m and m.group(1) == name.strip():
            out[name.strip()] = m.group(2)
    return out


def test_the_billing_switches_are_config_settings() -> None:
    missing = [f for f in _BILLING_SWITCHES if f not in Settings.model_fields]
    assert not missing, f"no longer in config.py, so this class guards nothing: {missing}"


@pytest.mark.parametrize("compose", _COMPOSE_FILES, ids=_compose_id)
def test_every_billing_switch_reaches_every_app_container_with_config_s_default(compose) -> None:
    """In both app services of all three files, each with config.py's default, so
    passing it through changes nothing until an operator sets it (#563)."""
    doc = yaml.safe_load(compose.read_text(encoding="utf-8")) or {}
    services = {n: s for n, s in (doc.get("services") or {}).items()
                if _API_COMMAND in str(s.get("command") or "") or _WORKER_COMMAND in str(s.get("command") or "")}
    assert len(services) >= 2, f"{compose.name}: expected an API and a worker, found {sorted(services)}"
    for name, service in services.items():
        defaults = _compose_defaults(service)
        for field in _BILLING_SWITCHES:
            var = field.upper()
            assert var in defaults, (
                f"{_compose_id(compose)} `{name}` does not pass {var} as `{var}=${{{var}:-...}}`, so "
                f"a value in deploy/.env never reaches the container (#563)")
            assert defaults[var] == _config_default(field), (
                f"{_compose_id(compose)} `{name}`: {var} defaults to {defaults[var]!r}, config.py to "
                f"{_config_default(field)!r}; passing it through must not change the deployment")


def test_every_billing_switch_is_documented_in_env_example_with_config_s_default() -> None:
    documented = dict(re.findall(r"^([A-Z_][A-Z0-9_]*)=(.*)$",
                                 _ENV_EXAMPLE.read_text(encoding="utf-8"), re.M))
    for field in _BILLING_SWITCHES:
        var = field.upper()
        assert var in documented, f"{var} is undocumented in deploy/.env.example (#563)"
        assert documented[var].strip() == _config_default(field), (
            f"deploy/.env.example sets {var}={documented[var]!r}; config.py's default is "
            f"{_config_default(field)!r}, and copying the example must not change behaviour")


# ── #325 · the provider class ───────────────────────────────────────────────

def test_there_is_a_provider_setting_to_guard() -> None:
    """Same shape as the judge-behaviour class: an empty left-hand side would
    pass the set differences below without reading a file."""
    found = _provider_settings()
    assert {"GEMINI_API_KEY", "OPENAI_API_KEY", "QWEN_API_KEY"} <= found, sorted(found)
    assert "GEMINI_TIMEOUT" in found, "the field #325 was filed on has left the class"


@pytest.mark.parametrize("compose", _COMPOSE_FILES, ids=_compose_id)
def test_every_provider_setting_reaches_every_container(compose) -> None:
    """⚠ EVERY compose file AND EVERY APP SERVICE, minus exactly the pinned
    shortfall. A key that reaches the API and not the worker is a judge that
    never grades (`23cddea`); a timeout that reaches neither cannot be tuned."""
    services = _app_services(compose)
    assert len(services) >= 2, (
        f"{compose.name}: expected an API and a worker service, found "
        f"{sorted(services)} — the parse or the service commands changed")
    cid = _compose_id(compose)
    excused = {var for var, files in _PROVIDER_SHORTFALL.items() if cid in files}
    for name, declared in services.items():
        missing = set(_provider_settings()) - declared
        assert not (missing - excused), (
            f"these provider settings exist in config.py but are NOT in "
            f"{cid}'s `{name}` environment allowlist, so a filled-in .env cannot "
            f"reach that container and the judge silently runs unconfigured "
            f"(#325): {sorted(missing - excused)}")
        stale = sorted(excused - missing)
        assert not stale, (
            f"{cid} `{name}` now carries {stale}, which _PROVIDER_SHORTFALL still "
            f"excuses for this file. Remove it there — a stale excuse is what "
            f"hides the next gap.")


# ── #376 · the offer class ──────────────────────────────────────────────────

def _offer_settings() -> set[str]:
    return _settings_named(lambda n: n.startswith(_OFFER_PREFIXES))


def test_there_is_an_offer_setting_to_guard() -> None:
    found = _offer_settings()
    assert "JUDGE_OFFER_CODE" in found and len(found) >= 5, sorted(found)


@pytest.mark.parametrize("compose", _OFFER_COMPOSE_FILES, ids=_compose_id)
def test_every_offer_setting_reaches_the_api_container(compose) -> None:
    """Per API service of each deploy/ compose file. Measured at 3de77ce before
    the fix: all five missing from both files — the offer could not be turned
    on by any deploy/.env."""
    services = _api_services(compose)
    assert services, f"no API service found in {compose.name} — parse looks wrong"
    for name, declared in services.items():
        missing = sorted(_offer_settings() - declared)
        assert not missing, (
            f"these offer settings exist in config.py but are NOT in "
            f"{_compose_id(compose)}'s `{name}` environment allowlist, so a "
            f"JUDGE_OFFER_CODE in deploy/.env never reaches the backend and the "
            f"offer is silently disabled: {missing}")


def test_every_offer_setting_is_documented_in_env_example() -> None:
    documented = set(re.findall(r"^([A-Z_][A-Z0-9_]*)=",
                                _ENV_EXAMPLE.read_text(encoding="utf-8"), re.M))
    missing = sorted(_offer_settings() - documented)
    assert not missing, (
        f"these offer settings are undocumented in deploy/.env.example: {missing}")


def test_every_provider_setting_is_documented_in_env_example() -> None:
    documented = set(re.findall(r"^([A-Z_][A-Z0-9_]*)=",
                                _ENV_EXAMPLE.read_text(encoding="utf-8"), re.M))
    missing = _provider_settings() - documented
    assert not (missing - _PROVIDER_UNDOCUMENTED), (
        "these provider settings are undocumented in deploy/.env.example: "
        f"{sorted(missing - _PROVIDER_UNDOCUMENTED)}")
    stale = sorted(_PROVIDER_UNDOCUMENTED - missing)
    assert not stale, (
        f"deploy/.env.example now documents {stale}; remove it from "
        f"_PROVIDER_UNDOCUMENTED.")


def test_the_provider_shortfall_names_only_real_files() -> None:
    """An excuse for a file that does not exist excuses nothing and hides a
    typo. Every file named in the shortfall must be one this guard sweeps."""
    known = {_compose_id(p) for p in _COMPOSE_FILES}
    for var, files in _PROVIDER_SHORTFALL.items():
        assert var in _provider_settings(), f"{var} is not a provider setting"
        assert files <= known, f"{var}: {sorted(files - known)} is not a swept compose file"


def test_the_guard_can_actually_see_the_compose_declarations() -> None:
    """The guard above passes trivially if the regex matches nothing.

    Both assertions are of the form "set difference is empty", which is satisfied
    just as well by an empty right-hand side that never parsed. Assert the parse
    found something real before trusting either.
    """
    declared = _declared_in_compose()
    assert len(declared) > 20, f"compose parse looks wrong — only {len(declared)} vars"
    assert "DATABASE_URL" in declared, "a known variable is missing from the parse"


@pytest.mark.parametrize("compose", _COMPOSE_FILES,
                         ids=[p.parent.name + "/" + p.name for p in _COMPOSE_FILES])
def test_the_per_service_parse_finds_the_api_and_the_worker(compose) -> None:
    """The per-service assertions loop over `_app_services`, and a loop over an
    empty dict passes without testing anything. Name what must be in it."""
    services = _app_services(compose)
    doc = yaml.safe_load(compose.read_text(encoding="utf-8")) or {}
    api = [n for n, s in (doc.get("services") or {}).items()
           if _API_COMMAND in str(s.get("command") or "")]
    worker = [n for n, s in (doc.get("services") or {}).items()
              if _WORKER_COMMAND in str(s.get("command") or "")]
    assert api, f"{compose.name}: no service runs {_API_COMMAND}"
    assert worker, f"{compose.name}: no service runs {_WORKER_COMMAND}"
    # Every app service must carry DATABASE_URL — a known-present variable, so a
    # service whose environment block failed to parse cannot pass silently.
    for name, declared in services.items():
        assert "DATABASE_URL" in declared, (
            f"{compose.name} `{name}`: environment parse found no DATABASE_URL")


# ── #349 · nothing is baked: the dotenv never enters the image ──────────────

_DOCKERIGNORE = _REPO / "backend" / ".dockerignore"
_DOCKERFILE = _REPO / "backend" / "Dockerfile"


def _dockerignore_rules() -> list[str]:
    assert _DOCKERIGNORE.is_file(), (
        "backend/.dockerignore is gone: `COPY . .` bakes a build host's gitignored "
        "backend/.env into the image, and every compose `NAME=${NAME:-default}` "
        "line then overrides it silently (#349)")
    return [line.strip() for line in _DOCKERIGNORE.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")]


def _ignored(path: str, rules: list[str]) -> bool:
    """Docker's .dockerignore semantics for the cases this guard needs: rules
    are Go filepath.Match patterns against the context-relative path, later
    rules win, and a `!` prefix re-includes. Enough for `.env` / `.env.*`."""
    import fnmatch
    verdict = False
    for rule in rules:
        negate = rule.startswith("!")
        pattern = rule[1:] if negate else rule
        if fnmatch.fnmatchcase(path, pattern.rstrip("/")):
            verdict = not negate
    return verdict


def test_the_dotenv_is_excluded_from_the_build_context() -> None:
    """The dotenv, under every name config.py or an operator would use, is out;
    the documented example stays in, because it is documentation and carries
    no value. Evaluated with the ignore semantics, not by grepping for the
    string `.env` -- a commented-out rule must not pass."""
    rules = _dockerignore_rules()
    for baked in (".env", ".env.local", ".env.prod"):
        assert _ignored(baked, rules), f"{baked} would be baked into the image (#349)"
    assert not _ignored(".env.example", rules), ".env.example is documentation; keep it"
    assert not _ignored("app/config.py", rules), "the rule set swallowed the app"


def test_the_dockerfile_still_copies_the_whole_context() -> None:
    """Why the ignore file matters: the Dockerfile's `COPY . .` is what would
    carry a dotenv in. If that ever becomes an allowlist of directories, the
    ignore file is belt-and-braces and this test can say so."""
    assert "COPY . ." in _DOCKERFILE.read_text(encoding="utf-8")



# ── #568 · dev2's confined role is required, never production's by default ──

def _role_entries(path) -> dict[str, str]:
    """`{service: the right-hand side of its DB_APP_ROLE entry}` for the app services of one compose file."""
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    out = {}
    for name, service in (doc.get("services") or {}).items():
        if name not in _app_services(path):
            continue
        for entry in service.get("environment") or []:
            key, _, value = str(entry).partition("=")
            if key.strip() == "DB_APP_ROLE":
                out[name] = value.strip()
    return out


def test_dev2_requires_its_own_db_app_role_and_has_no_default() -> None:
    """#568 · dev2 read `DB_APP_ROLE=${DB_APP_ROLE:-foxy_app}`, production's confined role, and was right only because
    its `.env` sets `foxy_app_dev`. Today a lost line fails closed (`foxy_dev` is not a member of `foxy_app`, so
    `SET LOCAL ROLE` is refused), and the tempting "fix" for that error is the grant that would let staging write to
    production. With `:?` compose refuses to start dev2 without the line, and says what to set (MAIN, 2026-10-17)."""
    entries = _role_entries(_COMPOSE_FILES[1])
    assert set(entries) == set(_app_services(_COMPOSE_FILES[1])) and len(entries) == 2, entries
    for service, value in entries.items():
        m = re.fullmatch(r"\$\{DB_APP_ROLE:\?(.+)\}", value)
        assert m, f"dev2's {service} reads DB_APP_ROLE as {value!r}: it must be required, with no default"
        assert "foxy_app_dev" in m.group(1), f"dev2's {service} does not say which role to set: {m.group(1)!r}"


@pytest.mark.parametrize("compose", _COMPOSE_FILES, ids=_compose_id)
def test_no_compose_file_defaults_db_app_role_to_production_s_role(compose) -> None:
    """#568 · production names no DB_APP_ROLE and takes config.py's `foxy_app`; no other stack may fall back to it."""
    for service, value in _role_entries(compose).items():
        assert not re.search(r":-\s*foxy_app\s*\}", value), f"{_compose_id(compose)} {service}: {value!r}"


# ── L52 · C · the refund cancel runs in the worker ──────────────────────────

#: What `billing_processor.cancel_subscription("paddle", ...)` reads: the key and which API host. Nothing else.
_WORKER_PADDLE = frozenset({"PADDLE_API_KEY", "PADDLE_ENV"})


def _worker_services(path) -> dict[str, set[str]]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return {name: _service_env(service)
            for name, service in (doc.get("services") or {}).items()
            if _WORKER_COMMAND in str(service.get("command") or "")}


@pytest.mark.parametrize("compose", _OFFER_COMPOSE_FILES,
                         ids=[p.parent.name + "/" + p.name for p in _OFFER_COMPOSE_FILES])
def test_the_worker_gets_exactly_the_paddle_settings_the_refund_cancel_reads(compose) -> None:
    """Without the key a refund's cancel fails for 48 hours and then pages someone; with more than the two, the
    worker holds Paddle settings it never reads."""
    workers = _worker_services(compose)
    assert workers, f"{compose.name}: no service runs {_WORKER_COMMAND}"
    for name, declared in workers.items():
        paddle_names = {n for n in declared if n.startswith("PADDLE_")}
        assert paddle_names == _WORKER_PADDLE, (
            f"{compose.name} `{name}` passes {sorted(paddle_names)}; the refund cancel needs exactly "
            f"{sorted(_WORKER_PADDLE)}")
