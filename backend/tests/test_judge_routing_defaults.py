"""#316 · the three-provider fold in judge_routing, guarded where it lives.

Q1 shipped `settings.gemini_model if provider == "gemini" else
settings.openai_model` in two places. With a third provider every name that is
not "gemini" took the second branch: a qwen org with no pin resolved to the
OpenAI default, sent `gpt-5.6` to dashscope, and wrote `judge_provider="qwen"`
beside `judge_model="gpt-5.6"` onto the verdict — a false provenance line in
the one artefact this product sells. It was found by reading and re-broken by
hand from a session scratchpad; nothing committed re-ran the check. These do.

Hermetic: settings are a namespace, no database is opened, no network.
"""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import judge_routing

_SETTINGS = SimpleNamespace(gemini_model="gemini-default", openai_model="openai-default",
                            qwen_model="qwen-default")


@pytest.fixture(autouse=True)
def _distinct_defaults(monkeypatch):
    """Three defaults that cannot be confused with each other, so a leg of the
    fold answering with a neighbour's model is visible as such."""
    monkeypatch.setattr(judge_routing, "get_settings", lambda: _SETTINGS)


@pytest.mark.parametrize("provider,expected", [
    ("gemini", "gemini-default"),
    ("openai", "openai-default"),
    ("qwen", "qwen-default"),      # the leg the ternary got wrong
])
def test_each_provider_defaults_to_its_own_setting(provider, expected):
    assert judge_routing.default_model(provider) == expected


def test_qwen_never_inherits_the_openai_default():
    """The regression by name. Under the ternary every non-gemini provider
    answered `openai_model`."""
    assert judge_routing.default_model("qwen") != _SETTINGS.openai_model
    assert judge_routing.allowed_models("qwen")[0] == "qwen-default"
    assert "openai-default" not in judge_routing.allowed_models("qwen")
    # A qwen org with no pin, or an unknown one, grades on qwen's default.
    assert judge_routing.resolve_model("qwen", None) == "qwen-default"
    assert judge_routing.resolve_model("qwen", "gpt-5.6") == "qwen-default"


def test_an_unknown_provider_is_refused_not_given_a_neighbours_model():
    """A fourth provider must fail loudly here rather than inherit a third's."""
    with pytest.raises(ValueError, match="no deployment default model"):
        judge_routing.default_model("anthropic")
    with pytest.raises(ValueError):
        judge_routing.allowed_models("anthropic")


def test_every_judge_provider_has_a_default_and_nothing_else_does():
    """The fold and the provider list are the same set. A provider added to
    one and not the other is a KeyError at grading time, or a dead default."""
    assert set(judge_routing._PROVIDER_DEFAULTS) == set(judge_routing.JUDGE_PROVIDERS)


def test_the_two_way_ternary_has_not_come_back():
    """Structural: the shape that caused it, `X if provider == "gemini" else Y`,
    is absent from the module. Any two-branch choice over three providers is
    the same defect whichever two it names."""
    source = Path(judge_routing.__file__).read_text(encoding="utf-8")
    code = "\n".join(line for line in source.splitlines() if not line.lstrip().startswith("#"))
    assert not re.search(r'if\s+provider\s*==\s*"[a-z]+"\s+else', code), \
        "a two-way provider ternary is back in judge_routing.py"
