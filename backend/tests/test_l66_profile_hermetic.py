"""L66 · F9-1, the Company profile: what holds without a database (foxy-extras `plans/l66-company-profile.md`,
Amendment 1).

* The fixed lists are the ones Step 0 reported and the owner accepted (O4): every item carries its source and the
  date it was read, and the items with no outside source say they are Foxy's own choice. The rules list is the
  crosswalk's 15 regime codes (O2), read from `docs/compliance/crosswalk.yaml` itself.
* Every label a kind of data maps to is one the SDK can write, read from the SDK's own source.
* The history's recipe is pinned by a hash, and the chain check finds a changed, a reordered, a missing and a
  dropped-from-the-end version.
* "Other" text is bounded: at most five entries of 80 characters, no control characters, no duplicates.
* Empty means today (M5): no module on the evidence path imports the profile, and only the named readers do.

Hermetic: it imports `app.company_profile`, which imports no web framework, and reads files.
"""

from __future__ import annotations

import ast
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app import company_profile as cp

BACKEND = Path(__file__).resolve().parents[1]
REPO = BACKEND.parent
APP = BACKEND / "app"
ORG = "11111111-1111-1111-1111-111111111111"


# ── the lists ──────────────────────────────────────────────────────────────────

def _codes(items) -> list[str]:
    return [i[0] for i in items]


def test_the_rules_are_the_crosswalks_fifteen_regimes_in_its_order():
    text = (REPO / "docs" / "compliance" / "crosswalk.yaml").read_text(encoding="utf-8")
    block = text[text.index("\nregimes:\n"):]
    block = block[:re.search(r"\n\S", block[1:]).start() + 1]
    ids = re.findall(r"^  - id: (\S+)$", block, re.M)
    assert len(ids) == 15, ids
    assert _codes(cp.RULES) == ids


def test_each_list_has_unique_codes_and_every_item_names_a_source():
    for name in ("INDUSTRIES", "RULES", "REGIONS", "USES", "EU_AI_ACT_LEVELS", "DATA_KINDS"):
        items = getattr(cp, name)
        codes = _codes(items)
        assert len(codes) == len(set(codes)), name
        assert "other" not in codes, f"{name}: 'other' is a box beside the list, never a code in it"
        for item in items:
            assert re.fullmatch(r"[a-z][a-z0-9_]*|[A-Z][A-Z0-9_]*", item[0]), (name, item[0])
            assert item[1] and item[2], (name, item)
            assert not {chr(0x2013), chr(0x2014)} & set(item[1] + item[2]), (name, item)


def test_the_sizes_are_the_ones_step_0_reported():
    assert len(cp.INDUSTRIES) == 13 and len(cp.RULES) == 15 and len(cp.REGIONS) == 10
    assert len(cp.USES) == 26 and len(cp.DATA_KINDS) == 21 and len(cp.EU_AI_ACT_LEVELS) == 4


def test_the_items_with_no_outside_source_say_they_are_foxys_own():
    """O4: the nine common uses, the software preset (SOC 2) and the PCI DSS pre-tick for payments, banking and
    retail are Foxy's own choices. Nothing else may claim that, and none of them may cite a law."""
    own_uses = {u[0] for u in cp.USES if u[2] == cp.FOXY_OWN}
    assert own_uses == {"customer_support", "drafting_content", "document_summaries", "document_search", "coding",
                        "transcription_translation", "agent_actions", "fraud_detection", "clinical_support"}
    own_presets = {(industry, lst, code) for industry, parts in cp.PRESETS.items()
                   for lst, entries in parts.items() for code, source in entries if source == cp.FOXY_OWN}
    assert own_presets == {("software", "rules", "SOC2"), ("payments", "rules", "PCI_DSS"),
                           ("banking_lending", "rules", "PCI_DSS"), ("retail", "rules", "PCI_DSS")}
    # Step 0 gave these no outside source either: the answer options ("anywhere", "not stated", "no personal
    # data") and the kinds it marked "none" or Foxy's code. They are Foxy's own, so they say so.
    own_elsewhere = {i[0] for name in ("INDUSTRIES", "RULES", "REGIONS", "EU_AI_ACT_LEVELS")
                     for i in getattr(cp, name) if i[2] == cp.FOXY_OWN}
    assert own_elsewhere == {"anywhere", "not_stated"}
    own_kinds = {k[0] for k in cp.DATA_KINDS if k[2] == cp.FOXY_OWN}
    assert own_kinds == {"credentials", "images", "documents", "video", "no_personal_data"}


def test_the_high_risk_uses_are_annex_iiis_points_and_nothing_else():
    annex = {u[0]: u[3] for u in cp.USES if u[3]}
    assert sorted(annex.values()) == sorted(["1(a)", "1(b)", "1(c)", "2", "3(a)", "3(b), 3(c)", "3(d)", "4(a)", "4(b)",
                                             "5(a)", "5(b)", "5(c)", "5(d)", "6", "7", "8(a)", "8(b)"])
    for code, words, source, ref in cp.USES:
        assert (cp.AI_ACT_SOURCE in source) == bool(ref), code


def test_the_eu_ai_act_levels_leave_out_a_prohibited_practice():
    assert _codes(cp.EU_AI_ACT_LEVELS) == ["not_stated", "high_risk", "transparency_only", "neither"]
    assert not any("prohibit" in (i[0] + i[1]).lower() for i in cp.EU_AI_ACT_LEVELS)


def test_presets_name_only_codes_from_their_lists():
    assert set(cp.PRESETS) <= set(_codes(cp.INDUSTRIES))
    for industry, parts in cp.PRESETS.items():
        assert set(parts) <= {"rules", "data_kinds"}, industry
        assert {c for c, _s in parts.get("rules", ())} <= set(_codes(cp.RULES)), industry
        assert {c for c, _s in parts.get("data_kinds", ())} <= set(_codes(cp.DATA_KINDS)), industry
    assert {i for i in cp.PRESETS} == {"healthcare", "health_plans", "payments", "banking_lending", "retail",
                                       "software"}


# ── the labels a kind maps to are labels the SDK writes ────────────────────────

def _sdk_labels() -> set[str]:
    pii = (REPO / "sdk" / "src" / "foxy_audit" / "pii.py").read_text(encoding="utf-8")
    policy = (REPO / "sdk" / "src" / "foxy_audit" / "policy.py").read_text(encoding="utf-8")
    labels: set[str] = set()
    for node in ast.walk(ast.parse(pii)):
        if isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == ["IDENTIFIER_LABELS"]:
            labels |= set(ast.literal_eval(node.value.args[0]))
        if isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == ["PRESIDIO_IDENTIFIERS"]:
            gen = node.value.args[0]
            labels |= {"presidio:" + e for e in ast.literal_eval(gen.generators[0].iter)}
    assert 'signals.add("health_info")' in pii, "the SDK no longer writes health_info where this test reads it"
    labels.add("health_info")
    # Presidio's own entities are all emitted (`f"presidio:{...}"`); LOCATION is emitted but is no identifier there.
    assert 'f"presidio:{r.entity_type.lower()}"' in pii and "LOCATION" in pii
    labels.add("presidio:location")
    labels |= set(re.findall(r'^\s+\("[a-z_]+\.[a-z_0-9]+", "([a-z_]+)"', policy, re.M))
    return labels


def test_every_mapped_label_is_one_the_sdk_writes():
    known = _sdk_labels()
    assert {"email", "credit_card", "health_id", "date_of_birth", "secret_key", "presidio:person"} <= known
    for code, _w, _s, labels, _text in cp.DATA_KINDS:
        assert set(labels) <= known, (code, sorted(set(labels) - known))


def test_kinds_with_no_label_say_so_by_mapping_none():
    unlabelled = {k[0] for k in cp.DATA_KINDS if not k[3]}
    assert unlabelled == {"children", "special_categories", "genetic", "criminal_records", "faces", "voice",
                          "biometrics", "images", "documents", "video", "no_personal_data"}
    assert {k[0] for k in cp.DATA_KINDS if not k[4]} == {"faces", "voice", "biometrics", "images", "documents",
                                                          "video"}


# ── the parts and the "other" boxes ────────────────────────────────────────────

def _company(**kw):
    base = {"industry": None, "industry_other": None, "rules": [], "rules_other": [], "regions": [],
            "regions_other": []}
    base.update(kw)
    return base


def test_a_company_part_is_put_in_the_lists_order():
    body = cp.clean_company(_company(industry="healthcare", rules=["GDPR", "HIPAA"], regions=["us", "eu_eea"]))
    assert body["rules"] == ["HIPAA", "GDPR"] and body["regions"] == ["eu_eea", "us"]
    assert set(body) == {"industry", "industry_other", "rules", "rules_other", "regions", "regions_other"}


@pytest.mark.parametrize("bad", [
    _company(industry="farming"),
    _company(industry="other"),
    _company(industry="healthcare", industry_other="Clinics"),
    _company(rules=["HIPAA", "HIPAA"]),
    _company(rules=["SOX"]),
    _company(regions=["anywhere", "us"]),
    _company(regions_other=["x" * 81]),
    _company(rules_other=["a", "b", "c", "d", "e", "f"]),
    _company(rules_other=["one", "one"]),
    _company(rules_other=["tab\there"]),
    _company(rules_other=["   "]),
    _company(rules_other=["zero​width"]),
])
def test_a_company_part_outside_the_bounds_is_refused(bad):
    with pytest.raises(ValueError):
        cp.clean_company(bad)


def test_an_other_answer_without_its_text_says_so():
    with pytest.raises(ValueError, match="'other' needs its text"):
        cp.clean_company(_company(industry="other"))
    with pytest.raises(ValueError, match="'other' needs its text"):
        cp.clean_system(_system(use="other", use_other=""))


def test_other_text_is_trimmed_and_normalised():
    body = cp.clean_company(_company(industry="other", industry_other="  Café chains  ",
                                     rules_other=["  Local rule  "]))
    assert body["industry_other"] == "Café chains" and body["rules_other"] == ["Local rule"]


def _system(**kw):
    base = {"use": None, "use_other": None, "data_kinds": [], "data_kinds_other": [],
            "eu_ai_act_level": "not_stated"}
    base.update(kw)
    return base


@pytest.mark.parametrize("bad", [
    _system(use="mind_reading"),
    _system(use="other"),
    _system(data_kinds=["no_personal_data", "names"]),
    _system(data_kinds=["no_personal_data"], data_kinds_other=["Payroll"]),
    _system(eu_ai_act_level="prohibited"),
    _system(data_kinds=["names", "names"]),
])
def test_a_system_part_outside_the_bounds_is_refused(bad):
    with pytest.raises(ValueError):
        cp.clean_system(bad)


def test_a_system_part_keeps_its_answers_in_the_lists_order():
    body = cp.clean_system(_system(use="credit_scoring", data_kinds=["bank_details", "names"],
                                   eu_ai_act_level="high_risk"))
    assert body == {"use": "credit_scoring", "use_other": None, "data_kinds": ["names", "bank_details"],
                    "data_kinds_other": [], "eu_ai_act_level": "high_risk"}


# ── the history's recipe and its check ─────────────────────────────────────────

AT = datetime(2026, 11, 18, 10, 0, 0, tzinfo=timezone.utc)
BODY = {"industry": "healthcare", "industry_other": None, "rules": ["HIPAA", "GDPR"],
        "rules_other": ["Clinic licence rule"], "regions": ["eu_eea"], "regions_other": []}


def test_the_recipe_is_pinned():
    """recipe 1: SHA-256 of the canonical JSON (sorted keys, no spaces, UTF-8) of the version's nine fields. A
    change to any part of it changes this hash, and every stored version would stop recomputing."""
    h = cp.version_hash(org_id=ORG, version=1, scope="company", system_id=None, body=BODY,
                        actor_email="admin@clinic.example", created_at=AT, prev_hash=cp.GENESIS)
    assert h == "a0ac39652477e85de46dcee68b8ff57eb684205e33bb8c0f0ca8c7bd054e59fa"
    assert cp.RECIPE == 1 and cp.GENESIS == "0" * 64


def _chain(n: int) -> list[dict]:
    rows, prev = [], cp.GENESIS
    for v in range(1, n + 1):
        row = {"version": v, "scope": "company", "system_id": None, "body": dict(BODY, industry_other=None),
               "actor_email": f"a{v}@clinic.example", "created_at": AT.replace(minute=v), "prev_hash": prev,
               "recipe": 1}
        row["version_hash"] = cp.version_hash(org_id=ORG, **{k: row[k] for k in (
            "version", "scope", "system_id", "body", "actor_email", "created_at", "prev_hash")})
        rows.append(row)
        prev = row["version_hash"]
    return rows


def test_an_intact_chain_verifies():
    assert cp.verify(ORG, _chain(4)) == (True, None)
    assert cp.verify(ORG, []) == (True, None)


def test_a_changed_version_is_found():
    rows = _chain(4)
    rows[1]["body"] = dict(rows[1]["body"], rules=["HIPAA"])
    assert cp.verify(ORG, rows) == (False, 2)
    rows = _chain(4)
    rows[2]["actor_email"] = "someone-else@clinic.example"
    assert cp.verify(ORG, rows) == (False, 3)


def test_a_relinked_version_is_found_even_when_its_own_hash_was_recomputed():
    """A writer who points a version at another predecessor and rehashes that one version still breaks the link."""
    rows = _chain(4)
    forged = rows[2]
    forged["prev_hash"] = "f" * 64
    forged["version_hash"] = cp.version_hash(org_id=ORG, **{k: forged[k] for k in (
        "version", "scope", "system_id", "body", "actor_email", "created_at", "prev_hash")})
    rows[3]["prev_hash"] = forged["version_hash"]
    rows[3]["version_hash"] = cp.version_hash(org_id=ORG, **{k: rows[3][k] for k in (
        "version", "scope", "system_id", "body", "actor_email", "created_at", "prev_hash")})
    assert cp.verify(ORG, rows) == (False, 3)


def test_a_missing_version_is_found():
    rows = _chain(4)
    del rows[1]
    assert cp.verify(ORG, rows) == (False, 2)


def test_a_dropped_last_version_is_found_by_the_account_trail():
    """The chain alone cannot see its own tail cut off; each save also wrote `profile.update` naming its version."""
    rows = _chain(4)[:3]
    assert cp.verify(ORG, rows) == (True, None)
    assert cp.verify(ORG, rows, named=[1, 2, 3, 4]) == (False, 4)
    assert cp.verify(ORG, rows, named=[3, 1, 2]) == (True, None)


def test_each_version_is_named_by_exactly_one_action():
    """RW2 (Amendment 2): a version no `profile.update` names, or that two name, is broken. The honest limit: a writer
    who adds both a version and its action is caught only against a copy the customer kept; nothing anchors this
    chain."""
    rows = _chain(3)
    assert cp.verify(ORG, rows, named=[1, 3]) == (False, 2)
    assert cp.verify(ORG, rows, named=[1, 2, 2, 3]) == (False, 2)
    assert cp.verify(ORG, rows, named=[1, 2, 3, 3]) == (False, 3)
    assert cp.verify(ORG, [], named=[1]) == (False, 1)


def test_a_trail_entry_with_no_integer_version_breaks_the_chain_at_its_place():
    """RW13: an action whose detail holds no integer version is unmatched from its place in the trail (the k-th save
    names version k), never a crash and never broken without a number; beside another problem the lower wins."""
    rows = _chain(3)
    for bad in (None, "two", 2.0, True, "2"):
        assert cp.verify(ORG, rows, named=[1, bad, 3]) == (False, 2), bad
    assert cp.verify(ORG, [], named=[None]) == (False, 1)
    changed = _chain(3)
    changed[0]["actor_email"] = "x@clinic.example"
    assert cp.verify(ORG, changed, named=[1, 2, None]) == (False, 1)
    assert cp.verify(ORG, rows, named=[1, 2, 3, None]) == (False, 4)


def test_another_workspaces_versions_do_not_verify_here():
    assert cp.verify("22222222-2222-2222-2222-222222222222", _chain(2)) == (False, 1)


def test_the_limit_names_an_anchor_only_where_anchor_py_anchors_the_profile():
    """#736 (L70) · the module's limit said a writer who adds both a version and its action is caught against the
    export "or a later anchor", and `anchor.py` anchors the ledger's head and the staff record's only. Each docstring
    that states the limit names an anchor as what catches that writer only if `anchor.py` names `profile_versions`,
    and otherwise says nothing anchors the chain. Read through `__doc__`, flattened: this file holds the words in its
    own literals."""
    anchored = "profile_versions" in (APP / "anchor.py").read_text(encoding="utf-8")
    for where, doc in (("company_profile's module docstring", cp.__doc__),
                       ("test_each_version_is_named_by_exactly_one_action",
                        test_each_version_is_named_by_exactly_one_action.__doc__)):
        flat = " ".join((doc or "").split())
        assert "caught only against a copy the customer kept" in flat, f"{where} no longer states the limit"
        if not anchored:
            caught = re.search(r"\bcaught\b[^.;:]*\banchor", flat, re.I)
            assert caught is None, f"{where} names an anchor as a protection: {caught.group(0)!r}"
            assert "nothing anchors this chain" in flat.lower(), f"{where} does not say nothing anchors this chain"


# ── L67 · #725 (plans/l67-company-profile-screens.md, Amendment 1, A1) ─────────

def test_a_named_version_below_one_is_unmatched_at_its_place_and_the_result_is_clamped():
    """#725 (c): a trail entry naming a version below 1 is unmatched at its place, as a non-integer entry is (RW13),
    and the broken version is always one of 1..n+1. Before L67 these read 0, 999 and 5: versions that do not exist.
    MUTATIONS (2026-11-19): without the clamp, and separately without `v >= 1`, this test alone failed."""
    rows = _chain(3)
    assert cp.verify(ORG, rows, named=[1, 2, 3, 0]) == (False, 4)
    assert cp.verify(ORG, rows, named=[1, 2, 3, -7]) == (False, 4)
    assert cp.verify(ORG, rows, named=[1, 2, 3, 999]) == (False, 4)
    assert cp.verify(ORG, [], named=[5]) == (False, 1)
    assert cp.verify(ORG, rows, named=[0, 1, 2, 3]) == (False, 1)
    for named in ([1, 2, 3, 0], [1, 2, 3, 999], [7, 1, 2, 3], [1, 2, 3, 3, 3]):
        ok, broken = cp.verify(ORG, rows, named=named)
        assert not ok and 1 <= broken <= len(rows) + 1, (named, broken)


@pytest.mark.parametrize("raw", ["²", "٢", "0", "01", "-1", "+1", " 1", "1 ", "1.0", "1e3", "", "9" * 10, "9" * 5001],
                         ids=["superscript", "arabic-indic", "zero", "leading-zero", "minus", "plus", "space-before",
                              "space-after", "decimal", "exponent", "empty", "ten-digits", "5001-digits"])
def test_a_trail_version_is_read_only_as_a_bounded_ascii_number(raw):
    """#725 (a): the trail's version text becomes a number only when it is 1 to 9 ASCII digits with no leading zero.
    Anything else names no version (so the chain reads broken at its place), never a ValueError: `int()` raised on
    "²", read "٢" as 2, and refuses more than 4,300 digits."""
    assert cp._named_version(raw) is None


def test_a_bounded_trail_version_reads_as_its_number():
    assert [cp._named_version(v) for v in ("1", "42", "999999999")] == [1, 42, 999999999]
    assert cp._named_version(None) is None and cp._named_version(3) is None


# ── empty means today: the readers ─────────────────────────────────────────────

#: The modules that may read the profile in L66. A new reader is a decision, so it fails here until named.
ALLOWED_READERS = {"routers/company_profile.py", "routers/account.py", "routers/admin_orgs.py"}
#: The evidence path: what writes, grades, seals, counts, verifies and prints a record. None may read the profile.
EVIDENCE_PATH = {"routers/logs.py", "worker.py", "judge.py", "gemini.py", "openai_judge.py", "qwen_judge.py",
                 "judge_routing.py", "policy_engine.py", "policy_snapshot.py", "chain.py", "verdicts.py",
                 "routers/passport.py", "routers/badge.py", "routers/verify.py", "routers/coverage.py",
                 "routers/analytics.py", "proof.py", "proof_digest.py", "anchor.py", "checkpoints.py",
                 "evidence_pack.py", "export_bundle.py", "usage.py", "webhook_delivery.py", "user_notifications.py",
                 # RW4 (Amendment 2): the Proof page, the review queue and the counts beside them
                 "routers/proof.py", "routers/reviews.py", "evidence_coverage.py", "review_counts.py"}
#: RW4: the forms a reader can take besides importing the module: the model, the right's column, the table by name.
PROFILE_NAMES = {"ProfileVersion", "profile_editor"}
PROFILE_TABLE = "profile_versions"


TARGET = "app.company_profile"


def _imported(rel: str, node) -> set[str]:
    """The absolute modules an import statement in `app/<rel>` can bind, relative levels resolved, so the router
    `app.routers.company_profile` (mounted by `main.py`) is not mistaken for the profile module itself."""
    if isinstance(node, ast.Import):
        return {a.name for a in node.names}
    package = ["app"] + rel.split("/")[:-1]
    base = package[:len(package) - (node.level - 1)] if node.level else []
    module = ".".join(base + ([node.module] if node.module else []))
    return {module} | {f"{module}.{a.name}" for a in node.names}


def _readers() -> set[str]:
    found = set()
    for path in APP.rglob("*.py"):
        rel = path.relative_to(APP).as_posix()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, (ast.Import, ast.ImportFrom)) and any(
                    m == TARGET or m.startswith(TARGET + ".") for m in _imported(rel, node)):
                found.add(rel)
    return found


def test_the_reader_scan_resolves_relative_imports():
    """The scan must be able to say yes, and must not say yes for the router of the same name."""
    def scan(rel, src):
        return any(m == TARGET or m.startswith(TARGET + ".")
                   for n in ast.walk(ast.parse(src)) if isinstance(n, (ast.Import, ast.ImportFrom))
                   for m in _imported(rel, n))
    assert scan("routers/logs.py", "from .. import company_profile")
    assert scan("worker.py", "from .company_profile import verify")
    assert scan("routers/logs.py", "from ..company_profile import verify")
    assert scan("x.py", "import app.company_profile")
    assert not scan("main.py", "from .routers import company_profile")
    assert not scan("routers/x.py", "from . import company_profile")


def _touches(rel: str, src: str) -> list[str]:
    """Every way `app/<rel>` reaches the profile: the module, the model or the column by name (an import, a name or
    an attribute), or the table in a string. The one exception is `proof.ISOLATION_TABLES`, the roster the platform
    isolation check probes for row-level security, which names every posture-A table and reads no answer."""
    tree = ast.parse(src)
    skip = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and [getattr(x, "id", None) for x in node.targets] == ["ISOLATION_TABLES"]:
            skip |= {id(n) for n in ast.walk(node)}
    found = []
    for node in ast.walk(tree):
        if id(node) in skip:
            continue
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            mods = _imported(rel, node)
            if any(m == TARGET or m.startswith(TARGET + ".") for m in mods):
                found.append("imports app.company_profile")
            if any(a.name in PROFILE_NAMES for a in node.names):
                found.append("imports " + ", ".join(a.name for a in node.names if a.name in PROFILE_NAMES))
        elif isinstance(node, ast.Name) and node.id in PROFILE_NAMES:
            found.append(node.id)
        elif isinstance(node, ast.Attribute) and node.attr in PROFILE_NAMES:
            found.append("." + node.attr)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and PROFILE_TABLE in node.value:
            found.append(repr(node.value[:60]))
    return found


def test_the_touch_scan_sees_every_form():
    assert _touches("worker.py", "from .models import AuditLog, ProfileVersion")
    assert _touches("worker.py", "from . import models\nx = models.ProfileVersion")
    assert _touches("routers/logs.py", "def f(u):\n    return u.profile_editor")
    assert _touches("policy_engine.py", "q = 'SELECT 1 FROM profile_versions'")
    assert _touches("routers/logs.py", "from .. import company_profile")
    assert not _touches("proof.py", "ISOLATION_TABLES = ('audit_logs', 'profile_versions')")
    assert not _touches("main.py", "from .routers import company_profile")


def test_no_module_on_the_evidence_path_reads_the_profile():
    assert {p for p in EVIDENCE_PATH if not (APP / p).exists()} == set(), "a path in EVIDENCE_PATH moved"
    found = {p: f for p in sorted(EVIDENCE_PATH)
             if (f := _touches(p, (APP / p).read_text(encoding="utf-8")))}
    assert found == {}


def test_only_the_named_modules_read_the_profile():
    readers = _readers()
    assert readers <= ALLOWED_READERS, sorted(readers - ALLOWED_READERS)
    assert {"routers/company_profile.py", "routers/account.py", "routers/admin_orgs.py"} <= readers
