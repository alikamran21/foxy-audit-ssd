"""L56 · the ledger takes the SDK's egress marks, bounded (foxy-extras plans/features-2027/f5-live-proof.md, Amendment 6).

`egress_checked` (`"compared"` or `"nothing_to_compare"`), `egress_stopped` (a whole number 1 to 2^31-1, never a
boolean) and `guard_mode` (`"observe"`, `"block"` or `"redact"`) join `LogIngest`'s allowlist. A value outside those
is refused with the phrase the SDK's degrade probe reads ("event_metadata contains unsupported fields"), so an SDK
whose marks this backend refuses strips them and keeps the batch (the API's answer never echoes the value:
integration/test_l56_egress.py). The marks describe
the SDK's check, not the interaction, and stay out of what the AI judge is shown (L57's check 12).
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.schemas import LogIngest

PHRASE = "event_metadata contains unsupported fields"


def _row(**meta):
    return {"prompt_hash": "a" * 64, "response_hash": "b" * 64, "token_count": 3, "policy_tag": "default",
            "event_metadata": meta}


@pytest.mark.parametrize("meta", [
    {"egress_checked": "compared"},
    {"egress_checked": "nothing_to_compare", "guard_mode": "observe"},
    {"egress_checked": "compared", "egress_stopped": 1, "guard_mode": "block"},
    {"egress_checked": "compared", "egress_stopped": 2 ** 31 - 1, "guard_mode": "redact"},
])
def test_the_marks_are_taken(meta):
    assert LogIngest(**_row(**meta)).event_metadata == meta


@pytest.mark.parametrize("key,value", [
    ("egress_checked", "checked"), ("egress_checked", True), ("egress_checked", None), ("egress_checked", ["compared"]),
    ("egress_stopped", 0), ("egress_stopped", -1), ("egress_stopped", 2 ** 31), ("egress_stopped", True),
    ("egress_stopped", "2"), ("egress_stopped", 1.5), ("egress_stopped", None),
    ("guard_mode", "monitor"), ("guard_mode", "BLOCK"), ("guard_mode", None), ("guard_mode", 1),
], ids=lambda v: repr(v))
def test_a_mark_outside_its_bounds_is_refused_as_the_degrade_probe_reads_it(key, value):
    with pytest.raises(ValidationError) as caught:
        LogIngest(**_row(**{key: value}))
    assert PHRASE in str(caught.value)


def test_the_judge_is_not_shown_the_marks_and_a_clean_row_projects_as_before():
    """The marks describe the SDK's check, as `commitment_key_id` describes its key: off the judge's allowlist, and a
    clean 1.21.0 row (the key id and `egress_checked` its only metadata) projects exactly as a row without metadata,
    so a verdict cannot move because an SDK started saying it checked."""
    from app.judge import content_blind_meta
    base = {"token_count": 3, "policy_tag": "default", "event_type": "interaction"}
    shown = content_blind_meta(dict(base, event_metadata={
        "provider": "openai", "egress_checked": "compared", "egress_stopped": 2, "guard_mode": "block"}))
    assert shown["event_metadata"] == {"provider": "openai"}, shown
    clean = content_blind_meta(dict(base, event_metadata={"commitment_key_id": "ab" * 8,
                                                         "egress_checked": "compared"}))
    assert clean == content_blind_meta(base), clean


# ── rework 1 (Amendment 7) ───────────────────────────────────────────────────────────────────────────────────────

import ast                                                                    # noqa: E402
import pathlib                                                                # noqa: E402

APP = pathlib.Path(__file__).resolve().parents[1] / "app"
SDK_DISPATCH = pathlib.Path(__file__).resolve().parents[2] / "sdk" / "src" / "foxy_audit" / "dispatch.py"


def _module_tuple(path: pathlib.Path, name: str) -> tuple:
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == [name]:
            return tuple(ast.literal_eval(node.value))
    raise AssertionError(f"{path.name} assigns no {name}")


def test_one_list_of_the_marks_read_by_ingest_the_resend_rule_and_the_judge():
    """R8 · `schemas.EGRESS_KEYS` is the one list: the allowlist, the resend rule and the judge's projection read it,
    and no other backend module spells a mark. It is the SDK's list (`dispatch.EGRESS_KEYS`)."""
    from app import judge, schemas
    assert schemas.EGRESS_KEYS == ("egress_checked", "egress_stopped", "guard_mode")
    assert schemas.EGRESS_KEYS == _module_tuple(SDK_DISPATCH, "EGRESS_KEYS")
    assert judge.SDK_ONLY_METADATA == frozenset({"commitment_key_id", *schemas.EGRESS_KEYS})
    for key in schemas.EGRESS_KEYS:
        assert (APP / "schemas.py").read_text(encoding="utf-8").count(f'"{key}"') == 1, key
        for other in ("judge.py", "routers/logs.py"):
            assert f'"{key}"' not in (APP / other).read_text(encoding="utf-8"), (other, key)


def test_check_egress_is_exported_and_check_3_coalesces_once():
    """R7 · `check_egress` in `proof.__all__`; check 3's SQL coalesces the metadata once, in its CTE."""
    from app import proof
    assert "check_egress" in proof.__all__
    assert str(proof._LOCAL_SQL).lower().count("coalesce") == 1, str(proof._LOCAL_SQL)


def test_check_11_leaves_out_the_tag_foxy_doctors_record_carries():
    """Rework 2 (R12) · check 11 leaves out `foxy doctor`'s test record by its tag, the one the doctor sends
    (sdk/src/foxy_audit/cli.py; its record is held to LogIngest by test_doctor_record_meets_log_ingest.py)."""
    import re
    from app import proof
    cli = (APP.parents[1] / "sdk" / "src" / "foxy_audit" / "cli.py").read_text(encoding="utf-8")
    assert re.findall(r'"policy_tag": "(\w+)"', cli) == [proof.DOCTOR_TAG]
