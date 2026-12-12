"""#550 · the demo form has no captcha, so no setting can make the server ask for one.

reCAPTCHA left book-a-demo.html on 2026-08-13 (the Cookie Policy's third-party promise), but `create_lead` still
checked a token for `source=demo` whenever `RECAPTCHA_SECRET_KEY` was set, and the page sends none: setting the secret
would have refused every demo request with a 400. The check, its helper, the request field and the setting are gone,
so the two cannot meet; an old `RECAPTCHA_SECRET_KEY` line in a deployed `.env` is ignored (`extra="ignore"`).
"""
import app.routers.leads as leads
from app.config import Settings, get_settings


def test_a_demo_lead_with_no_token_is_accepted_whatever_the_environment_holds(client, monkeypatch):
    monkeypatch.setenv("RECAPTCHA_SECRET_KEY", "a-secret-someone-set")
    if "recaptcha_secret_key" in Settings.model_fields:      # while the setting existed, this is what the env did
        monkeypatch.setattr(get_settings(), "recaptcha_secret_key", "a-secret-someone-set")
    r = client.post("/v1/leads", json={"email": "human@corp.com", "source": "demo", "message": "hi"})
    assert r.status_code == 200, r.text


def test_an_old_token_field_is_ignored_not_refused(client):
    r = client.post("/v1/leads", json={"email": "old-page@corp.com", "source": "demo", "message": "hi",
                                       "recaptcha_token": "anything"})
    assert r.status_code == 200, r.text


def test_nothing_of_the_check_is_left():
    assert not hasattr(leads, "_verify_recaptcha")
    assert "recaptcha_token" not in leads.LeadRequest.model_fields
    assert "recaptcha_secret_key" not in Settings.model_fields


def test_an_old_secret_in_the_environment_does_not_stop_startup(monkeypatch):
    monkeypatch.setenv("RECAPTCHA_SECRET_KEY", "left-over")
    Settings(_env_file=None)


def test_non_demo_source_is_not_gated(client):
    assert client.post("/v1/leads", json={"email": "s@corp.com", "source": "support",
                                          "message": "hi"}).status_code == 200
