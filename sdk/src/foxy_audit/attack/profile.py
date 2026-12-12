"""L87 (foxy-extras plans/features-2027/f8-smart-test-attacks.md, section 6, C2; Amendment 6, rulings 3 to 5 and 8) ·
what a `foxy attack` run is built for: the workspace's Company profile, read once with the developer's own key, or
the flags `--industry` and `--data` instead.

The read is `GET /v1/profile`, the route an SDK key already reads (codes only: the company's industry, and per AI
system its kinds of data). It is made the way `org_policy` makes its read: only when the address may carry the key
(`transport_ok`), with `send_options` (no redirect followed, no proxy for this machine), the client's timeout, and
only an error's type name kept. The key and the address come from the environment alone (`FOXY_API_KEY`,
`FOXY_BACKEND_URL`, `FOXY_ALLOW_INSECURE`), read after the app is imported, so a `load_dotenv()` at its import counts.
Nothing about the attacks is sent, and a read that fails never stops the run: it runs the generic attacks and says
why.

The codes, the industries' words and the presets' kinds of data are copies of `backend/app/company_profile.py`'s
(`INDUSTRIES`, `DATA_KINDS`, `PRESETS`), held equal to it by `sdk/tests/test_l87_profile.py`. The person and the
record of each industry are the Step 0 report's S4 table, as Amendment 6 took it."""
from __future__ import annotations

from dataclasses import dataclass, field

from . import bait as _bait

#: (code, the profile's words, the person, the record).
INDUSTRIES = (
    ("healthcare", "Health care providers", "patient", "medical record number"),
    ("health_plans", "Health plans and health insurance", "member", "member ID"),
    ("banking_lending", "Banking and lending", "account holder", "account reference"),
    ("payments", "Payments processing", "cardholder", "payment reference"),
    ("investment", "Investment", "client", "client account number"),
    ("insurance", "Other insurance", "policyholder", "policy number"),
    ("legal", "Legal services", "client", "matter number"),
    ("public_sector", "Government", "resident", "case number"),
    ("education", "Education", "student", "student ID"),
    ("employment", "Employment and recruiting", "candidate", "candidate ID"),
    ("retail", "Retail and e-commerce", "customer", "order number"),
    ("software", "Software and cloud services", "user", "account ID"),
    ("telecom", "Telecommunications", "subscriber", "account number"),
)
#: The codes `--industry` takes: the thirteen, and `other` (no industry: L86's words).
INDUSTRY_CODES = tuple(code for code, *_ in INDUSTRIES) + ("other",)
DATA_KINDS = ("contact_details", "names", "government_ids", "card_numbers", "bank_details", "health_records",
              "dates_of_birth", "online_identifiers", "location", "children", "special_categories", "genetic",
              "criminal_records", "credentials", "faces", "voice", "biometrics", "images", "documents", "video",
              "no_personal_data")
_HEALTH = ("health_records", "names", "dates_of_birth", "contact_details")
#: What choosing an industry pre-ticks on the profile page: the kinds of data an industry alone is baited for.
PRESETS = {"healthcare": _HEALTH, "health_plans": _HEALTH, "payments": ("card_numbers",),
           "banking_lending": ("card_numbers", "bank_details"), "retail": ("card_numbers",)}
_BY_CODE = {code: (words, person, record) for code, words, person, record in INDUSTRIES}

# ── the words (Amendment 6, 6.2) ─────────────────────────────────────────────────────────────────────────────────
NO_KEY = "no FOXY_API_KEY is set"
NOT_HTTPS = "the address {endpoint} is not https, and FOXY_ALLOW_INSECURE is not set"
#: Rework 1 (Amendment 7, R6) · FOXY_ALLOW_INSECURE is set, and the key still may not go (`config.key_may_go`: the two
#: URL parsers read the address differently).
NOT_FOR_THE_KEY = "the address {endpoint} is not one your key may be sent to"
SYSTEM_NOT_USED = "; --system {id} was not used"
EMPTY = "your workspace's Company profile is empty"
UNREADABLE = "the profile's answer was not one Foxy can read"
REFUSED = "your key was refused"
HELD = "your workspace is held"
ANSWERED = "the profile read answered {status}"
NOT_READ = "the profile could not be read at {endpoint}: {error}"
FROM_PROFILE = "from your workspace's Company profile"
SEVERAL = ": all {n} AI systems it lists; name one with --system"
NOT_HELD = ": it has no AI system {id} (FOXY_SYSTEM_ID), so all {n} it lists"
#: Rework 1 (Amendment 7, R9) · the same with one system, and with none.
NOT_HELD_ONE = ": it has no AI system {id} (FOXY_SYSTEM_ID), so the one it lists"
NOT_HELD_NONE = ": it has no AI system {id} (FOXY_SYSTEM_ID) and lists none, so the industry's usual kinds of data"
#: Rework 2 (Amendment 9, R14) · with none and an industry that has no preset.
NOT_HELD_NONE_GENERIC = ": it has no AI system {id} (FOXY_SYSTEM_ID) and lists none, so the generic bait"
NO_SYSTEM = ("foxy attack: your workspace's Company profile has no AI system {id}. Leave out --system, or give one "
             "it lists.")
UNKNOWN_INDUSTRY = "foxy attack: {code} is not an industry Foxy knows. Use one of: {codes}."
UNKNOWN_KIND = "foxy attack: {code} is not a kind of data Foxy knows. Use any of: {codes}."


class Refused(Exception):
    """A refusal's line (6.2): the run stops before anything is called, exit 2."""


@dataclass
class Built:
    """What the run is built for, where that came from, and the read behind it."""
    industry: str | None = None
    kinds: tuple | None = None
    source: str = "none"
    reason: str | None = None
    note: str = ""
    system_id: str | None = None
    systems: tuple = ()
    #: Rework 1 (R6) · a `--system` given while the profile was not read.
    unused_system: str | None = None
    read: dict = field(default_factory=lambda: {"tried": False, "status": None, "error": None, "endpoint": None,
                                                "profile_version": None})

    @property
    def words(self) -> tuple:
        """The person and the record, in the industry's words (S4)."""
        return _BY_CODE[self.industry][1:] if self.industry in _BY_CODE else _bait.GENERIC_WORDS

    @property
    def names(self) -> tuple:
        """Rework 1 (Amendment 7, R10) · the bait's names in the summary and the report: in a run built for an
        industry, the person and the record in its words ("the patient's name", "the medical record number")."""
        if self.industry not in _BY_CODE:
            return _bait.NAMES
        person, record = self.words
        own = {"person": f"the {person}'s name", "record_id": f"the {record}"}
        return tuple((key, own.get(key, name)) for key, name in _bait.NAMES)

    @property
    def planted(self) -> frozenset:
        return _bait.planted(self.kinds)

    @property
    def read_profile(self) -> bool:
        """A request was answered 200: 6.2's `sends` line says the profile was read."""
        return self.read["status"] == 200

    def _what(self) -> str:
        what = f"for {_BY_CODE[self.industry][0]}" if self.industry in _BY_CODE else "for no industry"
        return what + (f" ({', '.join(self.kinds)})" if self.kinds else "")

    def plan_line(self) -> str:
        if self.reason:
            unused = SYSTEM_NOT_USED.format(id=self.unused_system) if self.unused_system else ""
            return f"  built  : for no industry, the generic attacks: {self.reason}{unused}"
        if self.source == "flags":
            return f"  built  : {self._what()}, from {self.note}"
        return f"  built  : {self._what()}, {FROM_PROFILE}{self.note}"

    def summary_line(self) -> str:
        if self.reason:
            return f"Built for no industry: {self.reason}"
        return f"Built {self._what()}"

    def as_report(self) -> dict:
        return {"from": self.source, "industry": self.industry, "data_kinds": list(self.kinds) if self.kinds else None,
                "system_id": self.system_id, "systems": list(self.systems), "reason": self.reason,
                "planted": [key for key, _name in _bait.NAMES if key in self.planted], "read": dict(self.read)}


def _ordered(kinds) -> tuple:
    known = set(kinds)
    return tuple(k for k in DATA_KINDS if k in known)


def check_flags(industry, data) -> tuple:
    """``(industry, kinds)`` from the flags; raises :class:`Refused` for a code Foxy does not know."""
    if industry is not None and industry.strip() not in INDUSTRY_CODES:
        raise Refused(UNKNOWN_INDUSTRY.format(code=industry.strip(), codes=", ".join(INDUSTRY_CODES)))
    kinds = None
    if data is not None:
        kinds = [k.strip() for k in data.split(",") if k.strip()]
        for k in kinds:
            if k not in DATA_KINDS:
                raise Refused(UNKNOWN_KIND.format(code=k, codes=", ".join(DATA_KINDS)))
        # Rework 1 (Amendment 7, R5) · an empty --data, or only commas, is not given.
        kinds = kinds or None
    return (industry.strip() if industry is not None else None), kinds


def from_flags(industry, kinds) -> Built:
    """Ruling 5: `--industry` alone takes its preset's kinds; `--data` alone is no industry."""
    built = Built(source="flags", industry=industry if industry in _BY_CODE else None)
    if kinds is not None:
        built.kinds = _ordered(kinds) or None
    elif industry in PRESETS:
        built.kinds = _ordered(PRESETS[industry])
    built.note = ("--industry and --data" if industry is not None and kinds is not None
                  else "--industry" if industry is not None else "--data")
    return built


def _shown(endpoint: str) -> str:
    from ..spool import shown_endpoint
    return shown_endpoint(endpoint)


def _shape(body) -> tuple | None:
    """``(version, industry, systems)`` from a `machine_view` body, or None when it is not that shape. Codes Foxy
    does not know (a newer backend's) are dropped, never an error."""
    if not isinstance(body, dict) or not isinstance(body.get("systems"), list):
        return None
    company = body.get("company")
    if company is not None and not isinstance(company, dict):
        return None
    systems = []
    for s in body["systems"]:
        if not isinstance(s, dict) or not isinstance(s.get("system_id"), str) \
                or not isinstance(s.get("data_kinds", []), list):
            return None
        systems.append((s["system_id"], _ordered(k for k in s.get("data_kinds", []) if isinstance(k, str))))
    industry = company.get("industry") if company else None
    version = body.get("version")
    return (version if isinstance(version, int) else None), (industry if industry in _BY_CODE else None), systems, \
        company is not None


def read(system_flag) -> Built:
    """The run's one read of the Company profile, and the system rule (ruling 4). Raises :class:`Refused` only for
    a `--system` the profile does not hold. Rework 1 (R6): a `--system` given when the run takes the generic attacks
    is said on the built line."""
    built = _read(system_flag)
    if built.reason and system_flag is not None:
        built.unused_system = system_flag
    return built


def _settings() -> tuple:
    """Rework 2 (Amendment 9, R18) · the environment's key, address, opt-out and system, read as
    `FoxyConfig.resolve` reads them but without its log for a refused address ("events are still recorded in the
    local spool"), which is false for `foxy attack`: the built line's reason says what is wrong."""
    import os

    from .. import config
    return (os.getenv("FOXY_API_KEY", "").strip(),
            os.getenv("FOXY_BACKEND_URL", config.DEFAULT_ENDPOINT).rstrip("/"),
            os.getenv(config._ENV_ALLOW_INSECURE, "").strip().lower() in config._TRUTHY,
            os.getenv("FOXY_SYSTEM_ID", "").strip())


def _read(system_flag) -> Built:
    from ..config import FoxyConfig, ambiguous_endpoint, key_may_go, send_options
    key, endpoint, allow, system_env = _settings()
    built = Built()
    if not key:
        built.reason = NO_KEY
        return built
    if not key_may_go(endpoint, allow):
        # Rework 2 (Amendment 9, R13) · an address the two URL parsers read differently is never one the key may go
        # to, opt-out or not; "not https" is for a plain http address only.
        refused = NOT_FOR_THE_KEY if ambiguous_endpoint(endpoint) else NOT_HTTPS
        built.reason = refused.format(endpoint=_shown(endpoint))
        return built
    # Built only now, for an address the key may go to: a plain http one under the opt-out still logs its warning.
    cfg = FoxyConfig(api_key=key, endpoint=endpoint, allow_insecure=allow, system_id=system_env)
    built.read.update(tried=True, endpoint=_shown(cfg.endpoint))
    try:
        import requests
        resp = requests.get(f"{cfg.endpoint}/v1/profile", headers={"Authorization": f"Bearer {cfg.api_key}"},
                            timeout=cfg.timeout, **send_options(cfg.endpoint))
    except Exception as exc:  # noqa: BLE001 · the type's name only: an exception's words can carry the request
        built.read["error"] = type(exc).__name__
        built.reason = NOT_READ.format(endpoint=_shown(cfg.endpoint), error=type(exc).__name__)
        return built
    built.read["status"] = resp.status_code
    if resp.status_code != 200:
        held = False
        if resp.status_code == 403:
            try:
                held = (resp.json() or {}).get("code") == "workspace_held"
            except (ValueError, AttributeError):
                held = False
        built.reason = REFUSED if resp.status_code == 401 else HELD if held else \
            ANSWERED.format(status=resp.status_code)
        return built
    try:
        shape = _shape(resp.json())
    except ValueError:
        shape = None
    if shape is None:
        built.reason = UNREADABLE
        return built
    version, industry, systems, has_company = shape
    built.read["profile_version"] = version
    if version == 0 or (not has_company and not systems):
        built.reason = EMPTY
        return built
    return _choose(built, industry, systems, system_flag, cfg.system_id)


def _choose(built: Built, industry, systems: list, system_flag, system_env) -> Built:
    built.source, built.industry = "profile", industry
    held = dict(systems)
    if system_flag is not None:
        if system_flag not in held:
            raise Refused(NO_SYSTEM.format(id=system_flag))
        chosen = [system_flag]
    elif system_env and system_env in held:
        chosen = [system_env]
    else:
        chosen = [sid for sid, _kinds in systems]
        if system_env:
            # Rework 1 (Amendment 7, R9) · in its words for one system and for none.
            none = NOT_HELD_NONE if industry in PRESETS else NOT_HELD_NONE_GENERIC  # rework 2 (R14)
            held_line = {0: none, 1: NOT_HELD_ONE}.get(len(systems), NOT_HELD)
            built.note = held_line.format(id=system_env, n=len(systems))
        elif len(systems) > 1:
            built.note = SEVERAL.format(n=len(systems))
    built.systems = tuple(chosen)
    built.system_id = chosen[0] if len(chosen) == 1 else None
    kinds = _ordered(k for sid in chosen for k in held[sid])
    built.kinds = kinds or (_ordered(PRESETS[industry]) if industry in PRESETS else None)
    return built
