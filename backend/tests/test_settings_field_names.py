"""#350 — a Settings field with a `validation_alias` must still accept its own name.

Measured at dd7df85: `Settings(_env_file=None, judge_fail_closed=True)` read
back False, because `extra="ignore"` silently dropped a kwarg that matched no
alias, while `JUDGE_FAIL_CLOSED=True` read back True. No caller did this — every
test builds a SimpleNamespace or patches get_settings — so it was a trap, not a
bug: the first test to configure the switch by field name would have asserted
fail-open while believing it had set fail-closed.

Hermetic: no .env, no database, no network.
"""
from __future__ import annotations

import pytest
from pydantic import AliasChoices

from app.config import Settings

#: Every field that carries a validation_alias, derived from the model rather
#: than typed, so the next aliased field is covered the day it is added.
_ALIASED = {
    name: field.validation_alias
    for name, field in Settings.model_fields.items()
    if field.validation_alias is not None
}


def test_there_is_an_aliased_field_to_guard() -> None:
    assert "judge_fail_closed" in _ALIASED, sorted(_ALIASED)


@pytest.fixture(autouse=True)
def _no_alias_in_the_environment(monkeypatch):
    """`_env_file=None` keeps the .env file out; it does NOT keep os.environ
    out, and pydantic-settings reads every alias spelling from there. With
    JUDGE_FAIL_CLOSED=true exported -- as a dev shell testing the fail-closed
    switch would have it -- the "defaults to False" premise failed and the
    guard reported a defect that was the environment's (A3 round 2). Every
    spelling of every aliased field is removed for the test's duration."""
    for alias in _ALIASED.values():
        for spelling in (alias.choices if isinstance(alias, AliasChoices) else [alias]):
            monkeypatch.delenv(spelling, raising=False)


@pytest.mark.parametrize("name", sorted(_ALIASED))
def test_an_aliased_field_accepts_its_own_name(name) -> None:
    default = getattr(Settings(_env_file=None), name)
    assert default is False, f"{name}: this guard assumes a bool defaulting to False"
    assert getattr(Settings(_env_file=None, **{name: True}), name) is True, (
        f"Settings({name}=True) was dropped in silence — `validate_by_name` is "
        f"off again, so a caller using the field name gets the default (#350)")


@pytest.mark.parametrize("name", sorted(_ALIASED))
def test_every_alias_spelling_still_works(name) -> None:
    alias = _ALIASED[name]
    choices = alias.choices if isinstance(alias, AliasChoices) else [alias]
    for spelling in choices:
        assert getattr(Settings(_env_file=None, **{spelling: True}), name) is True, (
            f"{spelling} no longer sets {name}")
