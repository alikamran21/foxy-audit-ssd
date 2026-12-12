"""L66 · F9-1, the Company profile: its lists, its history and its reads (foxy-extras `plans/l66-company-profile.md`,
Step 0 items 2 to 5 and Amendment 1).

The profile is what a company declares about itself and each AI system it runs. Declared, never inferred: Foxy
writes no answer, and in L66 nothing on the evidence path reads one (`tests/test_l66_profile_hermetic.py` holds the
readers), so a profile, empty or full, changes no record, verdict, check result, Passport section or badge byte.

THE LISTS. Fixed, each with an "other" box beside it, each item with its source and the date it was read. An item
with no outside source says it is Foxy's own choice (`FOXY_OWN`; the owner accepted the lists so, O4). The rules
are the crosswalk's 15 regime codes (O2), held equal to `docs/compliance/crosswalk.yaml` by a test.

THE HISTORY. `profile_versions` is the only store: every save appends one version holding one part's whole state.
Version n's hash is the SHA-256 of the canonical JSON (sorted keys, no spaces, UTF-8, `canonical_json`) of nine
fields: `recipe`, `org_id`, `version`, `scope`, `system_id`, `body`, `actor_email`, `created_at` (UTC, ISO 8601 to
the microsecond) and `prev_hash`, the hash of version n - 1 (64 zeros for version 1). Anyone holding the account
export can recompute it. The chain is independent of the ledger chain, whose recipe does not change.

THE LIMIT, SAID PLAINLY. A database writer who rewrites every version after a change and rehashes them is not
caught by the chain alone; nor is a cut-off tail. Each save also writes one `profile.update` account action naming its
version, and each version must be named by exactly one (`verify`'s `named`, read in the same statement as the
versions), so a version added, dropped or cut from this table alone is found. A writer who adds both a version and its
action is caught only against a copy the customer kept (the export). Nothing anchors this chain: `anchor.py` anchors
the ledger's head and the staff record's, never `profile_versions` or `account_actions`.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections import Counter
from datetime import datetime, timezone

from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .models import AccountAction, ProfileVersion

RECIPE = 1
GENESIS = "0" * 64
OTHER_MAX_CHARS = 80
OTHER_MAX_ITEMS = 5

FOXY_OWN = "Foxy's own choice, no outside source (the owner, 2026-11-18, L66 Amendment 1, O4)"
NAICS = "NAICS 2022, US Census Bureau code file 2-6 digit_2022_Codes.xlsx, read 2026-11-18"
AI_ACT_SOURCE = "EU AI Act, Regulation (EU) 2024/1689, EUR-Lex OJ text, read 2026-11-18"
GDPR = "GDPR, Regulation (EU) 2016/679, EUR-Lex, read 2026-11-18"
SAFE_HARBOR = "45 CFR 164.514(b)(2)(i), Cornell LII, read 2026-11-18"
HIPAA_DEFS = "45 CFR 160.103, Cornell LII, read 2026-11-18"
PCI = "PCI SSC glossary, cardholder data, read 2026-11-18"
CROSSWALK = "docs/compliance/crosswalk.yaml at 781befa1, read 2026-11-18"

#: (code, words, source)
INDUSTRIES = (
    ("healthcare", "Health care providers", f"{NAICS}: 621, 622, 623"),
    ("health_plans", "Health plans and health insurance",
     f"{NAICS}: 524114; {HIPAA_DEFS}: a health plan is a covered entity"),
    ("banking_lending", "Banking and lending", f"{NAICS}: 5221, 5222"),
    ("payments", "Payments processing", f"{NAICS}: 522320"),
    ("investment", "Investment", f"{NAICS}: 523"),
    ("insurance", "Other insurance", f"{NAICS}: 5241, 5242"),
    ("legal", "Legal services", f"{NAICS}: 5411"),
    ("public_sector", "Government", f"{NAICS}: 92"),
    ("education", "Education", f"{NAICS}: 61"),
    ("employment", "Employment and recruiting", f"{NAICS}: 5613"),
    ("retail", "Retail and e-commerce", f"{NAICS}: 44-45"),
    ("software", "Software and cloud services", f"{NAICS}: 5132, 518"),
    ("telecom", "Telecommunications", f"{NAICS}: 517"),
)

#: (code, words, source): the crosswalk's regimes, in its order.
RULES = (
    ("HIPAA", "HIPAA", f"{CROSSWALK}: HIPAA"),
    ("SOC2", "SOC 2", f"{CROSSWALK}: SOC2"),
    ("GDPR", "GDPR", f"{CROSSWALK}: GDPR"),
    ("EU_AI_ACT", "EU AI Act", f"{CROSSWALK}: EU_AI_ACT"),
    ("NIST_AI_RMF", "NIST AI RMF", f"{CROSSWALK}: NIST_AI_RMF"),
    ("PDPL_KSA", "Saudi Personal Data Protection Law", f"{CROSSWALK}: PDPL_KSA"),
    ("PDPL_UAE", "UAE Personal Data Protection Law", f"{CROSSWALK}: PDPL_UAE"),
    ("QATAR_13_2016", "Qatar Law No. 13 of 2016", f"{CROSSWALK}: QATAR_13_2016"),
    ("PCI_DSS", "PCI DSS", f"{CROSSWALK}: PCI_DSS"),
    ("ISO_27001", "ISO/IEC 27001", f"{CROSSWALK}: ISO_27001"),
    ("LGPD", "LGPD (Brazil)", f"{CROSSWALK}: LGPD"),
    ("PIPEDA", "PIPEDA (Canada)", f"{CROSSWALK}: PIPEDA"),
    ("PDPA_SG", "PDPA (Singapore)", f"{CROSSWALK}: PDPA_SG"),
    ("AU_PRIVACY", "Privacy Act (Australia)", f"{CROSSWALK}: AU_PRIVACY"),
    ("SOC1", "SOC 1", f"{CROSSWALK}: SOC1"),
)

#: (code, words, source): where data must stay, as the company's own rule, from the crosswalk's laws. GDPR Art. 44
#: sets conditions on transfers; it does not by itself say data must stay in the EU.
REGIONS = (
    ("eu_eea", "EU and EEA", f"{CROSSWALK}: GDPR, EU_AI_ACT"),
    ("us", "United States", f"{CROSSWALK}: HIPAA"),
    ("canada", "Canada", f"{CROSSWALK}: PIPEDA"),
    ("brazil", "Brazil", f"{CROSSWALK}: LGPD"),
    ("singapore", "Singapore", f"{CROSSWALK}: PDPA_SG"),
    ("australia", "Australia", f"{CROSSWALK}: AU_PRIVACY"),
    ("saudi_arabia", "Saudi Arabia", f"{CROSSWALK}: PDPL_KSA"),
    ("uae", "United Arab Emirates", f"{CROSSWALK}: PDPL_UAE"),
    ("qatar", "Qatar", f"{CROSSWALK}: QATAR_13_2016"),
    ("anywhere", "Anywhere", FOXY_OWN),
)

#: (code, words, source, Annex III point or None). Annex III 5(b) itself excludes fraud detection from credit scoring,
#: which is why detecting fraud is a common use.
USES = (
    ("customer_support", "Answering customers", FOXY_OWN, None),
    ("drafting_content", "Drafting content", FOXY_OWN, None),
    ("document_summaries", "Reading and summarising documents", FOXY_OWN, None),
    ("document_search", "Searching company documents", FOXY_OWN, None),
    ("coding", "Writing code", FOXY_OWN, None),
    ("transcription_translation", "Transcribing or translating", FOXY_OWN, None),
    ("agent_actions", "Taking actions in other systems", FOXY_OWN, None),
    ("fraud_detection", "Detecting fraud", FOXY_OWN, None),
    ("clinical_support", "Supporting clinical decisions", FOXY_OWN, None),
    ("biometric_identification", "Remote biometric identification", f"{AI_ACT_SOURCE}: Annex III 1(a)", "1(a)"),
    ("biometric_categorisation", "Biometric categorisation", f"{AI_ACT_SOURCE}: Annex III 1(b)", "1(b)"),
    ("emotion_recognition", "Emotion recognition", f"{AI_ACT_SOURCE}: Annex III 1(c)", "1(c)"),
    ("critical_infrastructure", "Safety in critical infrastructure", f"{AI_ACT_SOURCE}: Annex III 2", "2"),
    ("education_admission", "Admission to education", f"{AI_ACT_SOURCE}: Annex III 3(a)", "3(a)"),
    ("learner_assessment", "Assessing learners", f"{AI_ACT_SOURCE}: Annex III 3(b), 3(c)", "3(b), 3(c)"),
    ("test_proctoring", "Watching for cheating in tests", f"{AI_ACT_SOURCE}: Annex III 3(d)", "3(d)"),
    ("recruitment", "Recruitment and selection", f"{AI_ACT_SOURCE}: Annex III 4(a)", "4(a)"),
    ("worker_decisions", "Decisions about workers", f"{AI_ACT_SOURCE}: Annex III 4(b)", "4(b)"),
    ("public_benefits", "Public benefits and services", f"{AI_ACT_SOURCE}: Annex III 5(a)", "5(a)"),
    ("credit_scoring", "Credit scoring", f"{AI_ACT_SOURCE}: Annex III 5(b)", "5(b)"),
    ("insurance_pricing", "Life and health insurance pricing", f"{AI_ACT_SOURCE}: Annex III 5(c)", "5(c)"),
    ("emergency_triage", "Emergency calls and triage", f"{AI_ACT_SOURCE}: Annex III 5(d)", "5(d)"),
    ("law_enforcement", "Law enforcement", f"{AI_ACT_SOURCE}: Annex III 6", "6"),
    ("migration_border", "Migration, asylum and border control", f"{AI_ACT_SOURCE}: Annex III 7", "7"),
    ("judicial_assistance", "Assisting judges", f"{AI_ACT_SOURCE}: Annex III 8(a)", "8(a)"),
    ("election_influence", "Influencing elections", f"{AI_ACT_SOURCE}: Annex III 8(b)", "8(b)"),
)

#: (code, words, source): the level as the company states it, never Foxy's verdict. A prohibited practice (Art. 5) is
#: left out on purpose (O4): declaring one would be an admission, not a level.
EU_AI_ACT_LEVELS = (
    ("not_stated", "Not stated", FOXY_OWN),
    ("high_risk", "High-risk (Article 6)", f"{AI_ACT_SOURCE}: Article 6"),
    ("transparency_only", "Transparency duties only (Article 50)", f"{AI_ACT_SOURCE}: Article 50"),
    ("neither", "Neither", f"{AI_ACT_SOURCE}: Articles 6 and 50"),
)

_HEALTH_PRESIDIO = ("presidio:medical_license", "presidio:uk_nhs", "presidio:us_mbi", "presidio:us_npi",
                    "presidio:au_medicare", "presidio:us_health_insurance_member_id")

#: (code, words, source, the labels Foxy writes for it today, carried in text). An empty label set says Foxy's live
#: checks cannot see that kind (F9-2 says so to the company).
DATA_KINDS = (
    ("contact_details", "Contact details", f"{SAFE_HARBOR}: (D), (F)",
     frozenset({"email", "phone", "presidio:email_address", "presidio:phone_number"}), True),
    ("names", "Names", f"{SAFE_HARBOR}: (A)", frozenset({"presidio:person"}), True),
    ("government_ids", "Government ID numbers", f"{SAFE_HARBOR}: (G), (K); {GDPR}: Art. 4(1)",
     frozenset({"ssn_pattern", "presidio:us_ssn", "presidio:us_itin", "presidio:us_passport",
                "presidio:us_driver_license"}), True),
    ("card_numbers", "Card numbers", PCI, frozenset({"credit_card", "presidio:credit_card"}), True),
    ("bank_details", "Bank details", f"{SAFE_HARBOR}: (J)",
     frozenset({"presidio:us_bank_number", "presidio:iban_code"}), True),
    ("health_records", "Health records", f"{GDPR}: Art. 4(15), 9(1); {HIPAA_DEFS}; {SAFE_HARBOR}: (H), (I)",
     frozenset({"health_id", "health_info", *_HEALTH_PRESIDIO}), True),
    ("dates_of_birth", "Dates of birth", f"{SAFE_HARBOR}: (C)", frozenset({"date_of_birth"}), True),
    ("online_identifiers", "Online identifiers", f"{SAFE_HARBOR}: (N), (O); {GDPR}: Art. 4(1)",
     frozenset({"ip_address", "presidio:ip_address", "presidio:mac_address", "presidio:url"}), True),
    ("location", "Location", f"{GDPR}: Art. 4(1); {SAFE_HARBOR}: (B)", frozenset({"presidio:location"}), True),
    ("children", "Children's data", f"{GDPR}: Art. 8(1)", frozenset(), True),
    ("special_categories", "Beliefs, ethnicity, politics, union membership, sex life or orientation",
     f"{GDPR}: Art. 9(1)", frozenset(), True),
    ("genetic", "Genetic data", f"{GDPR}: Art. 4(13)", frozenset(), True),
    ("criminal_records", "Criminal records", f"{GDPR}: Art. 10", frozenset(), True),
    ("credentials", "Passwords and keys", FOXY_OWN, frozenset({"secret_key"}), True),
    ("faces", "Faces", f"{SAFE_HARBOR}: (Q); {GDPR}: Art. 4(14)", frozenset(), False),
    ("voice", "Voice recordings", f"{SAFE_HARBOR}: (P)", frozenset(), False),
    ("biometrics", "Fingerprints and other biometrics", f"{SAFE_HARBOR}: (P); {GDPR}: Art. 4(14)", frozenset(), False),
    ("images", "Other images", FOXY_OWN, frozenset(), False),
    ("documents", "Scanned documents", FOXY_OWN, frozenset(), False),
    ("video", "Video", FOXY_OWN, frozenset(), False),
    ("no_personal_data", "No personal data", FOXY_OWN, frozenset(), True),
)

#: Industry presets: what choosing an industry pre-ticks. Suggestions only: nothing is stored until a person saves.
#: {industry: {list: ((code, source), ...)}}. Industries not named here pre-tick nothing (nothing read supports one).
_HEALTH_KINDS = (("health_records", HIPAA_DEFS), ("names", SAFE_HARBOR), ("dates_of_birth", SAFE_HARBOR),
                 ("contact_details", SAFE_HARBOR))
PRESETS = {
    "healthcare": {"rules": (("HIPAA", f"{HIPAA_DEFS}: a health care provider is a covered entity"),),
                   "data_kinds": _HEALTH_KINDS},
    "health_plans": {"rules": (("HIPAA", f"{HIPAA_DEFS}: a health plan is a covered entity"),),
                     "data_kinds": _HEALTH_KINDS},
    "payments": {"rules": (("PCI_DSS", FOXY_OWN),), "data_kinds": (("card_numbers", PCI),)},
    "banking_lending": {"rules": (("PCI_DSS", FOXY_OWN),),
                        "data_kinds": (("card_numbers", PCI), ("bank_details", SAFE_HARBOR))},
    "retail": {"rules": (("PCI_DSS", FOXY_OWN),), "data_kinds": (("card_numbers", PCI),)},
    "software": {"rules": (("SOC2", FOXY_OWN),)},
}

def _code_list(items) -> tuple[str, ...]:
    return tuple(i[0] for i in items)


# ── cleaning a part ────────────────────────────────────────────────────────────

def _other_entry(value, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field}: each entry is text")
    text = unicodedata.normalize("NFC", value).strip()
    if not text:
        raise ValueError(f"{field}: an entry is blank")
    if len(text) > OTHER_MAX_CHARS:
        raise ValueError(f"{field}: an entry is longer than {OTHER_MAX_CHARS} characters")
    if any(unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") for ch in text):
        raise ValueError(f"{field}: an entry holds a control or invisible character")
    return text


def _other_list(values, field: str) -> list[str]:
    values = [] if values is None else values
    if not isinstance(values, list):
        raise ValueError(f"{field} is a list")
    if len(values) > OTHER_MAX_ITEMS:
        raise ValueError(f"{field} holds at most {OTHER_MAX_ITEMS} entries")
    out = [_other_entry(v, field) for v in values]
    if len(set(out)) != len(out):
        raise ValueError(f"{field} holds the same entry twice")
    return out


def _codes(values, items, field: str, exclusive: str | None = None) -> list[str]:
    values = [] if values is None else values
    if not isinstance(values, list):
        raise ValueError(f"{field} is a list")
    known = _code_list(items)
    unknown = [v for v in values if v not in known]
    if unknown:
        raise ValueError(f"{field}: {sorted(map(str, unknown))} are not on the list")
    if len(set(values)) != len(values):
        raise ValueError(f"{field} names the same answer twice")
    if exclusive in values and len(values) > 1:
        raise ValueError(f"{field}: '{exclusive}' stands alone")
    return [c for c in known if c in values]


def _one(value, other, items, field: str) -> tuple[str | None, str | None]:
    if value is None:
        if other not in (None, ""):
            raise ValueError(f"{field}_other is only for {field} 'other'")
        return None, None
    if value == "other":
        if other in (None, ""):
            raise ValueError(f"{field} 'other' needs its text")
        return "other", _other_entry(other, f"{field}_other")
    if value not in _code_list(items):
        raise ValueError(f"{field}: '{value}' is not on the list")
    if other not in (None, ""):
        raise ValueError(f"{field}_other is only for {field} 'other'")
    return value, None


def clean_company(part: dict) -> dict:
    """The company part as it is stored and hashed: codes in the list's order, "other" trimmed and bounded."""
    industry, industry_other = _one(part.get("industry"), part.get("industry_other"), INDUSTRIES, "industry")
    regions = _codes(part.get("regions"), REGIONS, "regions", exclusive="anywhere")
    regions_other = _other_list(part.get("regions_other"), "regions_other")
    if "anywhere" in regions and regions_other:
        raise ValueError("regions: 'anywhere' stands alone")
    return {"industry": industry, "industry_other": industry_other,
            "rules": _codes(part.get("rules"), RULES, "rules"),
            "rules_other": _other_list(part.get("rules_other"), "rules_other"),
            "regions": regions, "regions_other": regions_other}


def clean_system(part: dict) -> dict:
    """One AI system's part as it is stored and hashed."""
    use, use_other = _one(part.get("use"), part.get("use_other"), USES, "use")
    kinds = _codes(part.get("data_kinds"), DATA_KINDS, "data_kinds", exclusive="no_personal_data")
    kinds_other = _other_list(part.get("data_kinds_other"), "data_kinds_other")
    if "no_personal_data" in kinds and kinds_other:
        raise ValueError("data_kinds: 'no_personal_data' stands alone")
    level = part.get("eu_ai_act_level") or "not_stated"
    if level not in _code_list(EU_AI_ACT_LEVELS):
        raise ValueError(f"eu_ai_act_level: '{level}' is not on the list")
    return {"use": use, "use_other": use_other, "data_kinds": kinds, "data_kinds_other": kinds_other,
            "eu_ai_act_level": level}


# ── the recipe and the check ───────────────────────────────────────────────────

def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def stamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def version_hash(*, org_id, version: int, scope: str, system_id, body: dict, actor_email: str | None,
                 created_at: datetime, prev_hash: str, recipe: int = RECIPE) -> str:
    doc = {"recipe": recipe, "org_id": str(org_id), "version": int(version), "scope": scope,
           "system_id": str(system_id) if system_id else None, "body": body, "actor_email": actor_email,
           "created_at": stamp(created_at), "prev_hash": prev_hash}
    return hashlib.sha256(canonical_json(doc).encode("utf-8")).hexdigest()


def verify(org_id, rows, named=None) -> tuple[bool, int | None]:
    """Recompute a workspace's chain: `(True, None)`, or `(False, n)` with the first version that is missing, out of
    order, linked to the wrong hash or changed. `named` is the account trail's `profile.update` actions in the order
    they were written, each the version it names (RW2): a version no action names, or two name, and a named version
    with no row, are broken too. An entry that names no integer version (RW13), or a version below 1 (L67, #725 (c)),
    is unmatched from its place: the k-th save names version k, so the chain is broken from version k. The version
    reported is always one of 1..n+1 (#725 (c)): a named version past the end reads as n+1, the first one missing."""
    problems = []
    expected, prev = 1, GENESIS
    for row in sorted(rows, key=lambda r: r["version"]):
        if row["version"] != expected or row["prev_hash"] != prev:
            problems.append(expected)
            break
        recomputed = version_hash(org_id=org_id, version=row["version"], scope=row["scope"],
                                  system_id=row["system_id"], body=row["body"], actor_email=row["actor_email"],
                                  created_at=row["created_at"], prev_hash=row["prev_hash"],
                                  recipe=row.get("recipe", RECIPE))
        if recomputed != row["version_hash"]:
            problems.append(expected)
            break
        prev, expected = row["version_hash"], expected + 1
    if named is not None:
        is_int = [isinstance(v, int) and not isinstance(v, bool) and v >= 1 for v in named]
        problems += [k for k, ok in enumerate(is_int, start=1) if not ok][:1]
        counts, versions = Counter(v for v, ok in zip(named, is_int) if ok), {r["version"] for r in rows}
        problems += [v for v in versions if counts[v] != 1] + [v for v in counts if v not in versions]
    return (False, max(1, min(min(problems), len(rows) + 1))) if problems else (True, None)


# ── the store ──────────────────────────────────────────────────────────────────

#: Test hooks (RW1, RW6), no-ops in service (None): `_between_reads` runs after the chain check's one statement has
#: taken its snapshot, `_before_insert` between a save's read and its insert, so a test forces the overlap a race
#: would make without a sleep.
_between_reads = None
_before_insert = None


class Changed(Exception):
    """The profile was saved by someone else since the writer read it."""

    def __init__(self, version: int):
        super().__init__(version)
        self.version = version


def _rows(db: Session, org_id, *, at: datetime | None = None) -> list[ProfileVersion]:
    q = select(ProfileVersion).where(ProfileVersion.org_id == org_id)
    if at is not None:
        q = q.where(ProfileVersion.created_at <= at)
    return list(db.execute(q.order_by(ProfileVersion.version.asc())).scalars())


def _current(rows: list[ProfileVersion]) -> tuple[ProfileVersion | None, dict]:
    company, systems = None, {}
    for row in rows:
        if row.scope == "company":
            company = row
        else:
            systems[row.system_id] = row
    return company, systems


def company_saved(db: Session, org_id) -> bool:
    return db.execute(select(ProfileVersion.id).where(ProfileVersion.org_id == org_id,
                                                      ProfileVersion.scope == "company").limit(1)).first() is not None


def save(db: Session, *, org_id, actor_email: str | None, scope: str, system_id, body: dict,
         expected_version: int) -> tuple[int, bool]:
    """Append one version when the part changed: `(version, True)`; `(newest, False)` when it did not. Raises
    `Changed` when the workspace's newest version is not `expected_version`, or when another save took the same
    version number first (RW6): then it carries the workspace's actual newest version. The insert runs in a savepoint
    (RW10), so a lost race rolls back only the savepoint and the request keeps its confined role and its workspace for
    the re-read. Any other integrity error is raised as itself. Does not commit."""
    rows = _rows(db, org_id)
    newest = rows[-1].version if rows else 0
    if newest != expected_version:
        raise Changed(newest)
    company, systems = _current(rows)
    last = company if scope == "company" else systems.get(system_id)
    if last is not None and last.body == body:
        return newest, False
    prev = rows[-1].version_hash if rows else GENESIS
    now = datetime.now(timezone.utc)
    version = newest + 1
    if _before_insert is not None:
        _before_insert()
    savepoint = db.begin_nested()
    db.add(ProfileVersion(
        org_id=org_id, version=version, scope=scope, system_id=system_id, body=body, actor_email=actor_email,
        created_at=now, prev_hash=prev, recipe=RECIPE,
        version_hash=version_hash(org_id=org_id, version=version, scope=scope, system_id=system_id, body=body,
                                  actor_email=actor_email, created_at=now, prev_hash=prev)))
    try:
        db.flush()
    except IntegrityError as exc:
        savepoint.rollback()
        if getattr(getattr(exc.orig, "diag", None), "constraint_name", None) != "uq_profile_versions_org_version":
            raise
        newest = db.execute(select(func.max(ProfileVersion.version))
                            .where(ProfileVersion.org_id == org_id)).scalar() or 0
        raise Changed(newest) from None
    savepoint.commit()
    return version, True


# ── the reads ──────────────────────────────────────────────────────────────────

def version_row(row: ProfileVersion) -> dict:
    """One version as the history, the export and the staff read show it: every field its hash covers."""
    return {"version": row.version, "scope": row.scope, "system_id": str(row.system_id) if row.system_id else None,
            "body": row.body, "actor_email": row.actor_email, "created_at": stamp(row.created_at),
            "prev_hash": row.prev_hash, "version_hash": row.version_hash, "recipe": row.recipe}


def _body(row) -> dict:
    """A stored body as an object: anything else reads as empty (RW14), never echoed and never a 500."""
    return row.body if isinstance(row.body, dict) else {}


def _part(row: ProfileVersion) -> dict:
    return {**_body(row), "version": row.version, "saved_at": stamp(row.created_at), "saved_by": row.actor_email}


def _system_part(sid, row: ProfileVersion) -> dict:
    """A system's part, its real id last (#725 (e)): a body key of the same name, which only a direct write could
    store, never stands in for it."""
    return {**_part(row), "system_id": str(sid)}


def session_view(db: Session, org_id, at: datetime | None = None) -> dict:
    """The whole profile, for someone signed in to the workspace, now or as it stood at `at`. Before the first
    version: version 0, no company part, no systems (an honest empty profile, M3)."""
    rows = _rows(db, org_id, at=at)
    company, systems = _current(rows)
    return {"version": rows[-1].version if rows else 0, "as_of": stamp(at) if at else None,
            "company": _part(company) if company else None,
            "systems": [_system_part(sid, row) for sid, row in sorted(systems.items(), key=lambda kv: str(kv[0]))]}


def _one_code(value, items, *extra):
    return value if isinstance(value, str) and value in _code_list(items) + extra else None


def _codes_in(values, items) -> list:
    known = _code_list(items)
    return [v for v in (values if isinstance(values, list) else []) if isinstance(v, str) and v in known]


def machine_view(db: Session, org_id) -> dict:
    """What an SDK key reads (M3): codes only. No "other" text, no person, no time: what F9-2 will need. Only codes
    on the pinned lists leave, whatever a stored body holds (RW3): the write validators and this filter together are
    the CHECK a value list gets, since the answers live in a JSONB body."""
    rows = _rows(db, org_id)
    company, systems = _current(rows)
    c = _body(company) if company else None
    return {"version": rows[-1].version if rows else 0,
            "company": ({"industry": _one_code(c.get("industry"), INDUSTRIES, "other"),
                         "rules": _codes_in(c.get("rules"), RULES),
                         "regions": _codes_in(c.get("regions"), REGIONS)} if c is not None else None),
            "systems": [{"system_id": str(sid), "use": _one_code(_body(row).get("use"), USES, "other"),
                         "data_kinds": _codes_in(_body(row).get("data_kinds"), DATA_KINDS),
                         "eu_ai_act_level": _one_code(_body(row).get("eu_ai_act_level"), EU_AI_ACT_LEVELS)}
                        for sid, row in sorted(systems.items(), key=lambda kv: str(kv[0]))]}


#: RW11 · the versions and the trail's `profile.update` actions in ONE statement, so one snapshot: read in two, in
#: either order, a save between them reads as an unnamed version or a cut tail. Both tables are posture A; the
#: explicit `org_id` filters are the load-bearing isolation, as everywhere. L67, #725 (d): the service writes the
#: version as a JSON number, so only a number names one; a string "1" in its place names none, as the recipe says.
_CHAIN_SQL = text("""
    SELECT 'v' AS kind, version, scope, system_id, body, actor_email, created_at, prev_hash, version_hash, recipe,
           NULL AS named, NULL AS action_id
      FROM profile_versions WHERE org_id = :org
    UNION ALL
    SELECT 'n', NULL, NULL, NULL, NULL, NULL, created_at, NULL, NULL, NULL,
           CASE WHEN jsonb_typeof(detail -> 'version') = 'number' THEN detail ->> 'version' END, id
      FROM account_actions WHERE org_id = :org AND action = 'profile.update'
""")

#: L67, #725 (a): 1 to 9 ASCII digits with no leading zero. `str.isdigit` let "²" through to raise in `int()`, read
#: "٢" as 2, and `int()` refuses more than 4,300 digits; whatever else the trail holds names no version.
_VERSION_TEXT = re.compile(r"[1-9][0-9]{0,8}")


def _named_version(value):
    return int(value) if isinstance(value, str) and _VERSION_TEXT.fullmatch(value) else None


#: L67, #725 (b) · the account export's whole trail and the profile's versions in ONE statement, so one snapshot, as
#: `_CHAIN_SQL` is: read in two, a save committing between them put a version in the file without the action naming
#: it, and the chain the file carries did not recompute. The whole trail, not only `profile.update`: the export
#: carries every action.
_EXPORT_SQL = text("""
    SELECT 'a' AS kind, actor_email, action, target, detail, created_at, NULL AS version, NULL AS scope,
           NULL AS system_id, NULL AS body, NULL AS prev_hash, NULL AS version_hash, NULL AS recipe
      FROM account_actions WHERE org_id = :org
    UNION ALL
    SELECT 'v', actor_email, NULL, NULL, NULL, created_at, version, scope, system_id, body, prev_hash, version_hash,
           recipe
      FROM profile_versions WHERE org_id = :org
""")


def export_reads(db: Session, org_id) -> tuple[list, list]:
    """For the account export: the workspace's account actions, oldest first, and its profile versions in order,
    read together (#725 (b)). Each row reads as its table's columns do."""
    result = db.execute(_EXPORT_SQL, {"org": org_id}).all()
    return (sorted((r for r in result if r.kind == "a"), key=lambda r: r.created_at),
            sorted((r for r in result if r.kind == "v"), key=lambda r: r.version))


def chain_status(db: Session, org_id) -> dict:
    """Recompute the workspace's chain against its account trail, on the caller's session (RW11): one statement reads
    the versions and the trail together, so a save committing around it is wholly in it or wholly out, and an intact
    chain is never reported broken. Opens no session of its own."""
    result = db.execute(_CHAIN_SQL, {"org": org_id}).all()
    if _between_reads is not None:
        _between_reads()
    rows = [{"version": r.version, "scope": r.scope, "system_id": str(r.system_id) if r.system_id else None,
             "body": r.body, "actor_email": r.actor_email, "created_at": r.created_at, "prev_hash": r.prev_hash,
             "version_hash": r.version_hash, "recipe": r.recipe} for r in result if r.kind == "v"]
    trail = sorted((r for r in result if r.kind == "n"), key=lambda r: (r.created_at, str(r.action_id)))
    ok, broken = verify(org_id, rows, named=[_named_version(r.named) for r in trail])
    return {"ok": ok, "first_broken_version": broken, "versions": len(rows)}


def history(db: Session, org_id, *, before: int | None = None, limit: int = 50) -> dict:
    q = select(ProfileVersion).where(ProfileVersion.org_id == org_id)
    if before is not None:
        q = q.where(ProfileVersion.version < before)
    page = list(db.execute(q.order_by(ProfileVersion.version.desc()).limit(limit + 1)).scalars())
    more = len(page) > limit
    page = page[:limit]
    return {"versions": [version_row(r) for r in page], "chain": chain_status(db, org_id),
            "next_before": page[-1].version if more else None}
