"""#597 · `mock_llm.py --live` sends where the documented variable says. `demo/.env.example`, the README's examples
and the SDK all use FOXY_BACKEND_URL, and the demo read only FOXY_ENDPOINT, so a backend set the documented way was
ignored by `--live`.

L16 rework 1 · the SDK reads FOXY_BACKEND_URL itself. The demo passes `endpoint=` only for `--endpoint`, or for the
old FOXY_ENDPOINT when FOXY_BACKEND_URL is not set. A FOXY_BACKEND_URL handed over as `endpoint=` went through the
SDK's code door, which raises on a plain-http address off this machine, where its env door logs and holds the events
instead. The demo makes requests of its own with the API key (the delivery wait, the dashboard link), so when the SDK
holds or refuses the address, `--live` says so and stops: nothing of the demo's goes there either.

Driven, not read: `main()` runs with `--live` through `enable_live` and the SDK's own `FoxyConfig.resolve`, with the
spool in a temporary folder, delivery not started and `requests` recording instead of sending.
"""
from __future__ import annotations

import importlib
import pathlib
import re
import sys

import pytest

_DEMO = pathlib.Path(__file__).resolve().parent


class _Stop(Exception):
    pass


def _live(monkeypatch, tmp_path, env: dict, argv=(), sent=None):
    """`main()` with `--live`: the module and what `main()` returned, or None when it reached the first call after
    `enable_live`. Every `requests.get` and `.post` is recorded into `sent` and answers nothing."""
    import requests
    sent = [] if sent is None else sent

    def record(url, *args, **kwargs):
        sent.append(url)
        raise requests.ConnectionError("recorded, not sent")
    monkeypatch.setattr(requests, "get", record)
    monkeypatch.setattr(requests, "post", record)
    for name in ("FOXY_BACKEND_URL", "FOXY_ENDPOINT", "FOXY_ALLOW_INSECURE"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    for name in ("mock_llm", "demo.mock_llm"):
        sys.modules.pop(name, None)
    monkeypatch.syspath_prepend(str(_DEMO))
    mod = importlib.import_module("mock_llm")
    from foxy_audit import dispatch, org_policy
    monkeypatch.setattr(dispatch, "resume", lambda cfg: None)       # no delivery thread outlives the test
    monkeypatch.setattr(org_policy, "register", lambda cfg: None)
    real, mod.built_clients = mod.FoxyClient, []

    def client(**kwargs):                                            # the demo's own spool is not touched
        kwargs["spool_path"] = str(tmp_path / "spool.sqlite3")
        mod.built_clients.append(real(**kwargs))
        return mod.built_clients[-1]

    def stop():
        raise _Stop
    monkeypatch.setattr(mod, "FoxyClient", client)
    monkeypatch.setattr(mod, "_report_sdk_version", stop)          # the first call after enable_live
    monkeypatch.setattr(sys, "argv", ["mock_llm.py", "--live", "--api-key", "foxy_sk_not_a_real_key_but_set", *argv])
    try:
        return mod, mod.main()
    except _Stop:
        return mod, None


@pytest.mark.parametrize("env,argv,want", [
    ({"FOXY_BACKEND_URL": "http://127.0.0.1:2"}, (), "http://127.0.0.1:2"),
    ({"FOXY_BACKEND_URL": "http://127.0.0.1:2", "FOXY_ENDPOINT": "http://127.0.0.1:3"}, (), "http://127.0.0.1:2"),
    ({"FOXY_ENDPOINT": "http://127.0.0.1:3"}, (), "http://127.0.0.1:3"),
    ({"FOXY_BACKEND_URL": "http://127.0.0.1:2"}, ("--endpoint", "http://127.0.0.1:4"), "http://127.0.0.1:4"),
    ({}, (), "http://127.0.0.1:8000"),
    # #599 · set but blank is unset: the SDK read `FOXY_BACKEND_URL=` as the address "", and the demo waited on it.
    ({"FOXY_BACKEND_URL": ""}, (), "http://127.0.0.1:8000"),
    ({"FOXY_BACKEND_URL": "  "}, (), "http://127.0.0.1:8000"),
    ({"FOXY_BACKEND_URL": "", "FOXY_ENDPOINT": "http://127.0.0.1:3"}, (), "http://127.0.0.1:3"),
], ids=["the-sdk-reads-backend-url", "backend-url-before-the-old-name", "the-old-name-alone", "the-flag-first",
        "neither", "blank-backend-url", "spaces-backend-url", "blank-backend-url-then-the-old-name"])
def test_the_live_endpoint(monkeypatch, tmp_path, env, argv, want):
    mod, rc = _live(monkeypatch, tmp_path, env, argv)
    assert rc is None, "main() stopped before its first call after enable_live"
    assert (mod.foxy.cfg.endpoint, mod._LIVE["endpoint"]) == (want, want)


def test_an_off_machine_http_backend_url_is_held_and_live_stops(monkeypatch, tmp_path, capsys):
    """The SDK's env door for FOXY_BACKEND_URL: a plain-http address off this machine is held, not raised. The demo
    then says so and stops, because its own delivery wait and dashboard link would send the API key there."""
    sent = []
    mod, rc = _live(monkeypatch, tmp_path, {"FOXY_BACKEND_URL": "http://staging.example.internal:8000"}, sent=sent)
    assert [c.cfg.endpoint_refused for c in mod.built_clients] == [True], \
        "the live client was not built through the SDK's env door, which holds the address"
    assert rc == 2 and sent == [], (rc, sent)
    assert "refused http://staging.example.internal:8000" in capsys.readouterr().out


@pytest.mark.parametrize("env,argv", [({"FOXY_ENDPOINT": "http://staging.example.internal:8000"}, ()),
                                      ({}, ("--endpoint", "http://staging.example.internal:8000"))],
                         ids=["the-old-name", "the-flag"])
def test_an_off_machine_http_endpoint_given_to_the_demo_is_said_not_a_traceback(monkeypatch, tmp_path, capsys,
                                                                               env, argv):
    """Handed to the SDK as `endpoint=`, the same address raises InsecureEndpointError (its code door). The demo
    catches it and says the same sentence, and nothing is sent."""
    sent = []
    mod, rc = _live(monkeypatch, tmp_path, env, argv, sent=sent)
    assert rc == 2 and sent == [], (rc, sent)
    assert "refused http://staging.example.internal:8000" in capsys.readouterr().out


@pytest.mark.parametrize("env,argv", [
    ({"FOXY_BACKEND_URL": "http://demo-user:s3cret-pw@staging.example.internal:8000/api"}, ()),
    ({}, ("--endpoint", "http://demo-user:s3cret-pw@staging.example.internal:8000/api")),
], ids=["held-by-the-env-door", "raised-by-the-code-door"])
def test_a_refused_address_is_shown_without_its_credentials(monkeypatch, tmp_path, capsys, env, argv):
    """#599 · the refusal printed the whole address, `user:password@` included; the SDK's own refusal shows only the
    scheme, host and port. So does the demo's now."""
    _mod, rc = _live(monkeypatch, tmp_path, env, argv)
    out = capsys.readouterr().out
    assert rc == 2, rc
    assert "refused http://staging.example.internal:8000:" in out, out
    assert "s3cret-pw" not in out and "demo-user" not in out, out


def test_the_default_address_is_the_sdks_own():
    """#599 · the demo kept its own copy of the SDK's default address, used only by `--help`. It takes the SDK's."""
    import ast

    from foxy_audit.config import DEFAULT_ENDPOINT
    tree = ast.parse((_DEMO / "mock_llm.py").read_text(encoding="utf-8"))
    assigned = [n for n in tree.body if isinstance(n, ast.Assign)
                and any(getattr(t, "id", None) == "DEFAULT_ENDPOINT" for t in n.targets)]
    assert not assigned, "mock_llm.py keeps its own DEFAULT_ENDPOINT beside the SDK's"
    imported = [a.name for n in tree.body if isinstance(n, ast.ImportFrom) and n.module == "foxy_audit.config"
                for a in n.names]
    assert "DEFAULT_ENDPOINT" in imported, imported
    assert DEFAULT_ENDPOINT == "http://127.0.0.1:8000"


def test_the_env_example_and_the_readme_name_the_variable_the_demo_reads():
    assert re.search(r"^FOXY_BACKEND_URL=", (_DEMO / ".env.example").read_text(encoding="utf-8"), re.M)
    readme = " ".join((_DEMO / "README.md").read_text(encoding="utf-8").split())
    assert "`--endpoint`, else the SDK's own `FOXY_BACKEND_URL`, else the older `FOXY_ENDPOINT`" in readme, \
        "the README's --live sentence names another order"
