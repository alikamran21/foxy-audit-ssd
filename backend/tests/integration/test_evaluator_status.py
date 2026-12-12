"""Evaluator availability must never be represented as a clean verdict — and
/v1/health's evaluator block must describe THIS org's judge (#1).

The endpoint is authenticated per org and grading is routed per org, so the
block answers from `judge_routing.resolve_judge_routing`, mirroring the worker.
The deployment's platform keys are still reported, under `providers` /
`models`, as a fact about the box."""

from types import SimpleNamespace

import pytest


def _deployment(monkeypatch, **keys):
    """Platform keys for the three providers; anything not named is absent."""
    from app.routers import health
    values = dict(gemini_api_key="", gemini_model="gemini-2.5-flash",
                  openai_api_key="", openai_model="gpt-5.6",
                  qwen_api_key="", qwen_model="qwen-plus")
    values.update(keys)
    monkeypatch.setattr(health, "get_settings", lambda: SimpleNamespace(**values))


def test_health_reports_unavailable_evaluator(make_org, client, monkeypatch):
    _deployment(monkeypatch)
    org = make_org()   # no policy row: default routing, gemini on its own key, none stored
    response = client.get("/v1/health", headers=org["auth"])

    assert response.status_code == 200
    # STILL AN EXACT DICT. `providers` is the per-provider platform truth Q3
    # added; `routing` is the org's own (#1): gemini selected, own mode, not
    # callable because no key was ever stored. `models` names only providers
    # that have a platform key, so with none configured it is empty.
    assert response.json()["evaluator"] == {
        "providers": {"gemini": False, "openai": False, "qwen": False},
        "models": {},
        "routing": {"provider": "gemini", "key_mode": "own",
                    "callable": {"gemini": False}, "problems": {}},
        "provider": "gemini",
        "model": "gemini-2.5-flash",
        "status": "unavailable",
        "configured": False,
        "verdicts_advisory": True,
    }


@pytest.mark.parametrize("provider,key_kw,model", [
    ("openai", {"openai_key": "byok-openai"}, "gpt-5.6"),
    ("qwen", {"qwen_key": "byok-qwen"}, "qwen-plus"),
])
def test_health_names_the_provider_this_org_is_routed_to(
        make_org, client, monkeypatch, configure_judge, provider, key_kw, model):
    """#1 · the regression by name. Reproduced at 04463f0: on a deployment
    holding only a gemini platform key, an org routed to OpenAI or Qwen on its
    own key was told `provider: "gemini"` — the worker would never call gemini
    for it. The answer must come from the org's resolved routing."""
    _deployment(monkeypatch, gemini_api_key="platform-gemini")
    org = make_org()
    configure_judge(org["org_id"], provider=provider, key_mode="own",
                    gemini_key=None, **key_kw)
    evaluator = client.get("/v1/health", headers=org["auth"]).json()["evaluator"]

    assert evaluator["provider"] == provider
    assert evaluator["model"] == model
    assert evaluator["configured"] is True and evaluator["status"] == "configured"
    assert evaluator["routing"] == {"provider": provider, "key_mode": "own",
                                    "callable": {provider: True}, "problems": {}}
    # The platform facts are unchanged by who this org is: the box holds gemini.
    assert evaluator["providers"] == {"gemini": True, "openai": False, "qwen": False}
    assert evaluator["models"] == {"gemini": "gemini-2.5-flash"}


def test_a_platform_key_this_org_may_not_spend_is_not_its_judge(
        make_org, client, monkeypatch, configure_judge):
    """A qwen-only deployment, and a free-tier org routed to qwen with no key
    of its own. The worker resolves this to own mode with no key and grades
    nothing; until #1 the block said `configured: True, provider: qwen`."""
    _deployment(monkeypatch, qwen_api_key="platform-qwen")
    org = make_org()
    configure_judge(org["org_id"], provider="qwen", key_mode="platform",
                    gemini_key=None)   # not premium → platform mode is refused
    evaluator = client.get("/v1/health", headers=org["auth"]).json()["evaluator"]

    assert evaluator["configured"] is False and evaluator["status"] == "unavailable"
    assert evaluator["provider"] == "qwen"          # what it asked for …
    assert evaluator["routing"]["key_mode"] == "own"   # … and what it resolved to
    assert evaluator["routing"]["callable"] == {"qwen": False}
    assert evaluator["providers"]["qwen"] is True    # the box does hold the key


def test_health_reports_a_qwen_only_deployment_as_configured(make_org, client,
                                                             monkeypatch, configure_judge):
    """The regression Q3 fixed, pinned so it cannot come back — now for an org
    that is actually allowed to grade on that key: premium, platform mode.

    `configured` read gemini's key alone, so this deployment — which grades
    every event with Qwen — answered "unavailable".
    """
    _deployment(monkeypatch, qwen_api_key="platform-qwen")
    org = make_org()
    configure_judge(org["org_id"], provider="qwen", key_mode="platform",
                    gemini_key=None, plan_tier="premium")
    evaluator = client.get("/v1/health", headers=org["auth"]).json()["evaluator"]

    assert evaluator["configured"] is True
    assert evaluator["status"] == "configured"
    assert evaluator["provider"] == "qwen"
    assert evaluator["model"] == "qwen-plus"
    assert evaluator["routing"] == {"provider": "qwen", "key_mode": "platform",
                                    "callable": {"qwen": True}, "problems": {}}
    assert evaluator["providers"] == {"gemini": False, "openai": False, "qwen": True}
    assert evaluator["models"] == {"qwen": "qwen-plus"}


def test_a_multi_judge_org_reports_every_selected_provider(
        make_org, client, monkeypatch, configure_judge):
    """`provider` keeps the configured word; `callable` says which legs work."""
    _deployment(monkeypatch)
    org = make_org()
    configure_judge(org["org_id"], provider="gemini+openai", key_mode="own",
                    gemini_key="byok-gemini", openai_key=None)
    evaluator = client.get("/v1/health", headers=org["auth"]).json()["evaluator"]

    assert evaluator["routing"]["provider"] == "gemini+openai"
    assert evaluator["routing"]["callable"] == {"gemini": True, "openai": False}
    assert evaluator["provider"] == "gemini" and evaluator["configured"] is True


def test_gemini_fallback_is_unknown_not_clean(monkeypatch):
    from app import gemini

    monkeypatch.setattr(
        gemini,
        "get_settings",
        lambda: SimpleNamespace(gemini_api_key="", judge_fail_closed=False),
    )
    verdict = gemini.evaluate({"policy_tag": "judge_smoke", "token_count": 1})

    assert verdict.policy_breach is False
    assert verdict.decision == "unknown"
    assert verdict.reason.startswith("evaluator_unavailable:")
