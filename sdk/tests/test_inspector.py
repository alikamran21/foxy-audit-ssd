"""L58 · `foxy inspect`: the findings, the policy in force, the report, and what the command must never do.

foxy-extras plans/features-2027/f1-inspector.md, section 5 and Amendment 1. Each finding has a project that raises
it and one that does not (TST-7). The setup findings are resolved the way the SDK resolves them
(`FoxyConfig.resolve` and FoxyClient's own corrections, `org_policy`'s table, doctor's key source,
`dispatch.health`), never by a copy, so the fixtures change the environment, the code or the files those readers
read, and nothing else.

Rework 1 (5.7) adds R2 and R6 to R10. Since R9 a workspace whose setting this machine cannot read is "not known",
not "none", so a fixture that expects INT-003 gives the machine an API key and a cached "none set".
"""
from __future__ import annotations

import ast
import hashlib
import json
import logging
import os
import pathlib
import re
import socket
import sqlite3
import stat
import subprocess
import sys

import pytest

from foxy_audit import cli, dispatch, org_policy, ruleset, sidecar, spool
from foxy_audit.config import FoxyConfig
from foxy_audit.inspector import output as inspector_report

REPO = pathlib.Path(__file__).resolve().parents[2]
needs_checkout = pytest.mark.skipif(not (REPO / "docs" / "sdk" / "inspector.md").exists(),
                                    reason="docs/ is not in the sdist")

#: A system id the ledger takes: `str(uuid.UUID(raw)) == raw` (client._checked_system_id).
SYSTEM = "0b6f3c1e-4a7d-4f7e-9c2a-5d8e1f2a3b4c"

HIPAA_OBSERVE = {"svc.py": '''
import foxy_audit as foxy
@foxy.audit(policy="hipaa")
def ask(p):
    return p
'''}
BLOCKED_DEFAULT = {"svc.py": '''
import foxy_audit as foxy
@foxy.audit(policy="default", mode="block")
def ask(p):
    return p
'''}
UNAUDITED_CALL = {"svc.py": '''
from openai import OpenAI
client = OpenAI()
def ask(p):
    return client.chat.completions.create(model="m", messages=p)
'''}
GDPR_BLOCKED = {"svc.py": HIPAA_OBSERVE["svc.py"].replace('policy="hipaa"', 'policy="gdpr", mode="block"')}
KEY_IN_CODE = {"svc.py": '''
from foxy_audit import FoxyClient
fx = FoxyClient(api_key=load_key())
@fx.audit("hipaa")
def ask(p): return p
'''}


@pytest.fixture(autouse=True)
def _machine(tmp_path, monkeypatch):
    """A machine with no Foxy settings: every FOXY_* the developer's shell holds is removed, but the spool path
    the conftest gives each test. HOME is the test's own, and the report goes to a folder of the test's own."""
    for name in list(os.environ):
        if name.startswith("FOXY_") and name != "FOXY_SPOOL_PATH":
            monkeypatch.delenv(name)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("FOXY_INSPECT_REPORT", str(tmp_path / "report"))


def _project(tmp_path, files: dict, name: str = "project") -> pathlib.Path:
    root = tmp_path / name
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text.lstrip("\n"), encoding="utf-8", newline="\n")
    return root


def _inspect(capsys, *args) -> tuple[int, str, str]:
    code = cli.main(["inspect", *map(str, args)])
    out, err = capsys.readouterr()
    return code, out, err


def _report(*_) -> dict:
    """The last report, from the folder `FOXY_INSPECT_REPORT` names (one per test, whatever the project)."""
    return json.loads((pathlib.Path(os.environ["FOXY_INSPECT_REPORT"]) / "report.json").read_text(encoding="utf-8"))


def _summary(s: dict) -> str:
    noun = "finding" if s["findings"] == 1 else "findings"
    return f"{s['findings']} {noun}: {s['high']} high, {s['medium']} medium, {s['low']} low"


def _ids(report: dict) -> set[str]:
    return {f["id"] for f in report["findings"]}


def _run(tmp_path, capsys, files: dict) -> dict:
    code, _, err = _inspect(capsys, _project(tmp_path, files))
    assert code == 0, err
    return _report(tmp_path)


def _spool_rows(n: int, key: str, prefix: str = "e") -> None:
    cfg = FoxyConfig.resolve()
    sp = spool.EventSpool(os.environ["FOXY_SPOOL_PATH"])
    for i in range(n):
        sp.enqueue(dispatch.ingest_url(cfg.endpoint), key, {"event_id": f"{prefix}{i}", "client_id": "c-test"})


def _org_cache(mode: str | None) -> None:
    """The workspace's sdk_enforcement as a program here last fetched it; None is a cached "none set"."""
    cfg = FoxyConfig.resolve()
    path = pathlib.Path(os.environ["FOXY_SPOOL_PATH"]).parent / "org_policy.json"
    path.write_text(json.dumps({org_policy._disk_key(cfg): {"mode": mode, "fetched_at": 1_700_000_000.0}}),
                    encoding="utf-8")


def _known_workspace(monkeypatch) -> None:
    """R9 · a machine that knows its workspace has no opinion: an API key, and a cached "none set"."""
    monkeypatch.setenv("FOXY_API_KEY", "k-test")
    _org_cache(None)


def _fresh_process() -> None:
    """Each `foxy inspect` is a process of its own; in one test process the module dispatcher keeps the caps it
    first opened a spool path with. Forget them, as a new process would."""
    dispatch._DISPATCHER._spool_settings.pop(FoxyConfig.resolve().spool_path or None, None)


# ── 1 · each finding: a project that raises it and one that does not (TST-7) ─────────────────────────────────

def test_cov_001_raised_by_an_unaudited_call_and_not_by_an_audited_one(tmp_path, capsys):
    report = _run(tmp_path, capsys, UNAUDITED_CALL)
    assert "COV-001" in _ids(report)
    [cov] = [f for f in report["findings"] if f["id"] == "COV-001"]
    assert cov["where"] == [{"file": "svc.py", "line": 4}] and cov["count"] == 1
    audited = {"svc.py": UNAUDITED_CALL["svc.py"].replace("def ask", "import foxy_audit\n@foxy_audit.audit()\ndef ask")}
    assert "COV-001" not in _ids(_run(tmp_path / "b", capsys, audited))


def test_int_003_regulated_policy_in_observe(tmp_path, capsys, monkeypatch):
    _known_workspace(monkeypatch)
    report = _run(tmp_path, capsys, HIPAA_OBSERVE)
    assert "INT-003" in _ids(report)
    [fn] = report["audited_functions"]
    assert fn["mode"] == {"value": "observe", "source": "default"}
    assert report["machine"]["workspace_mode"].startswith("none set (cached ")
    blocked = {"svc.py": HIPAA_OBSERVE["svc.py"].replace('policy="hipaa"', 'policy="hipaa", mode="block"')}
    assert "INT-003" not in _ids(_run(tmp_path / "b", capsys, blocked))
    # The workspace's cached sdk_enforcement may always tighten: read from the cache beside the spool.
    _org_cache("block")
    report = _run(tmp_path / "c", capsys, HIPAA_OBSERVE)
    assert "INT-003" not in _ids(report)
    assert report["audited_functions"][0]["mode"] == {"value": "block", "source": "workspace"}


def test_int_003_is_not_raised_on_a_mode_set_at_run_time(tmp_path, capsys):
    files = {"svc.py": HIPAA_OBSERVE["svc.py"].replace('policy="hipaa"', 'policy="hipaa", mode=pick_mode()')}
    report = _run(tmp_path, capsys, files)
    assert "INT-003" not in _ids(report)
    assert report["audited_functions"][0]["mode"]["value"] == "set at run time"


def test_int_003_cites_rows_by_tag(tmp_path, capsys, monkeypatch):
    """A1.4 · a gdpr tag cites GDPR-001 and GDPR-002; a hipaa tag cites no HIPAA row (none exists for 164.502(b))."""
    _known_workspace(monkeypatch)
    files = {"svc.py": '''
import foxy_audit as foxy
@foxy.audit(policy="hipaa")
def a(p): return p
@foxy.audit(policy="gdpr_basic")
def b(p): return p
'''}
    rows = {tuple(sorted(r["id"] for r in f["rows"]))
            for f in _run(tmp_path, capsys, files)["findings"] if f["id"] == "INT-003"}
    assert rows == {("NIST-004", "NIST-005"), ("GDPR-001", "GDPR-002", "NIST-004", "NIST-005")}


def test_int_004_the_api_key_as_commitment_key(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("FOXY_API_KEY", "k-same")
    monkeypatch.setenv("FOXY_COMMITMENT_KEY", "k-same")
    assert "INT-004" in _ids(_run(tmp_path, capsys, BLOCKED_DEFAULT))
    monkeypatch.setenv("FOXY_COMMITMENT_KEY", "k-different-and-long-enough-0123456789")
    assert "INT-004" not in _ids(_run(tmp_path / "b", capsys, BLOCKED_DEFAULT))


def test_int_004_a_key_file_that_holds_no_key(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("FOXY_API_KEY", "k-test")
    key_file = pathlib.Path(sidecar.default_key_path(os.environ["FOXY_SPOOL_PATH"]))
    key_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.write_text("", encoding="utf-8")
    assert "INT-004" in _ids(_run(tmp_path, capsys, BLOCKED_DEFAULT))
    key_file.unlink()
    report = _run(tmp_path / "b", capsys, BLOCKED_DEFAULT)
    assert "INT-004" not in _ids(report), "no key file yet: a program here makes one"
    assert not key_file.exists(), "the Inspector never makes the key file"


def test_int_004_is_not_raised_without_an_api_key_or_with_keys_given_in_code(tmp_path, capsys, monkeypatch):
    report = _run(tmp_path, capsys, BLOCKED_DEFAULT)
    assert "INT-004" not in _ids(report)
    assert "sends nothing" in report["machine"]["commitment_key"]
    monkeypatch.setenv("FOXY_COMMITMENT_KEY", "k-same")
    monkeypatch.setenv("FOXY_API_KEY", "k-same")
    in_code = {"svc.py": '''
from foxy_audit import FoxyClient
fx = FoxyClient(api_key=load_key())
@fx.audit(mode="block")
def ask(p): return p
'''}
    assert "INT-004" not in _ids(_run(tmp_path / "b", capsys, in_code)), "the key in code is never read"


def test_int_005_audit_required_off_under_a_regulated_policy(tmp_path, capsys, monkeypatch):
    assert "INT-005" in _ids(_run(tmp_path, capsys, GDPR_BLOCKED))
    monkeypatch.setenv("FOXY_AUDIT_REQUIRED", "on")
    monkeypatch.setenv("FOXY_API_KEY", "k-test")        # with no key, a client turns it off (R6, below)
    assert "INT-005" not in _ids(_run(tmp_path / "b", capsys, GDPR_BLOCKED))
    monkeypatch.delenv("FOXY_AUDIT_REQUIRED")
    monkeypatch.delenv("FOXY_API_KEY")
    in_code = {"svc.py": '''
from foxy_audit import FoxyClient
fx = FoxyClient(audit_required=True)
@fx.audit("hipaa", mode="block")
def ask(p): return p
'''}
    assert "INT-005" not in _ids(_run(tmp_path / "c", capsys, in_code))
    assert "INT-005" not in _ids(_run(tmp_path / "d", capsys, BLOCKED_DEFAULT)), "not under a default policy"


def test_int_006_the_spool_above_80_percent_of_its_cap(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("FOXY_API_KEY", "k-test")
    monkeypatch.setenv("FOXY_SPOOL_MAX_ROWS", "10")
    _spool_rows(8, "k-test")
    assert "INT-006" not in _ids(_run(tmp_path, capsys, BLOCKED_DEFAULT)), "8 of 10 is not above 80%"
    _spool_rows(9, "k-test")
    assert "INT-006" in _ids(_run(tmp_path / "b", capsys, BLOCKED_DEFAULT))
    monkeypatch.setenv("FOXY_SPOOL_MAX_ROWS", "0")
    _fresh_process()
    assert "INT-006" not in _ids(_run(tmp_path / "c", capsys, BLOCKED_DEFAULT)), "a cap of 0 is no cap"


def test_int_006_for_a_client_whose_key_is_set_in_code(tmp_path, capsys, monkeypatch):
    """R7 · this machine's key and address are not that client's, so its own count is not known here: only the
    file's total is checked, and the report says so."""
    monkeypatch.setenv("FOXY_API_KEY", "k-test")
    monkeypatch.setenv("FOXY_SPOOL_MAX_ROWS", "10")
    _spool_rows(9, "k-test")
    report = _run(tmp_path, capsys, KEY_IN_CODE)
    assert "INT-006" not in _ids(report), "9 of 10 under this machine's key is not that client's count"
    _spool_rows(8, "k-other", prefix="o")
    [f] = [f for f in _run(tmp_path / "b", capsys, KEY_IN_CODE)["findings"] if f["id"] == "INT-006"]
    assert "not known for this client" in f["source"], "17 of the file's 20 is checked, and the pair is not known"


def test_int_006_reads_the_caps_from_the_spools_own_count(tmp_path, capsys, monkeypatch):
    """R7 · the caps are the ones the readout opened the spool with (`stats`), not worked out again. In a process
    that already runs a client, the dispatcher holds the caps it opened this spool with."""
    monkeypatch.setenv("FOXY_API_KEY", "k-test")
    _spool_rows(9, "k-test")
    cfg = FoxyConfig.resolve()
    monkeypatch.setitem(dispatch._DISPATCHER._spool_settings, cfg.spool_path or None,
                        {"max_rows": 10, "receipt_ttl": cfg.spool_receipt_ttl})
    assert "INT-006" in _ids(_run(tmp_path, capsys, BLOCKED_DEFAULT)), "9 of the 10 the spool was opened with"


def test_int_006_never_creates_a_spool(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("FOXY_API_KEY", "k-test")
    path = pathlib.Path(os.environ["FOXY_SPOOL_PATH"])
    report = _run(tmp_path, capsys, BLOCKED_DEFAULT)
    assert "INT-006" not in _ids(report)
    assert not path.exists() and not list(path.parent.glob(path.name + "*"))


def test_int_008_the_classifier_off(tmp_path, capsys, monkeypatch):
    assert "INT-008" not in _ids(_run(tmp_path, capsys, BLOCKED_DEFAULT))
    monkeypatch.setenv("FOXY_INJECTION_CLASSIFIER", "off")
    report = _run(tmp_path / "b", capsys, BLOCKED_DEFAULT)
    assert "INT-008" in _ids(report)
    monkeypatch.delenv("FOXY_INJECTION_CLASSIFIER")
    in_code = {"svc.py": '''
from foxy_audit import FoxyClient
fx = FoxyClient(injection_classifier=False)
@fx.audit(mode="block")
def ask(p): return p
'''}
    [f] = [f for f in _run(tmp_path / "c", capsys, in_code)["findings"] if f["id"] == "INT-008"]
    assert f["where"] == [{"file": "svc.py", "line": 2}]


def test_int_009_the_response_scan_off(tmp_path, capsys, monkeypatch):
    assert "INT-009" not in _ids(_run(tmp_path, capsys, BLOCKED_DEFAULT))
    monkeypatch.setenv("FOXY_RESPONSE_SCAN", "off")
    assert "INT-009" in _ids(_run(tmp_path / "b", capsys, BLOCKED_DEFAULT))


def test_int_010_no_system_id(tmp_path, capsys, monkeypatch):
    assert "INT-010" in _ids(_run(tmp_path, capsys, BLOCKED_DEFAULT))
    monkeypatch.setenv("FOXY_SYSTEM_ID", SYSTEM)
    assert "INT-010" not in _ids(_run(tmp_path / "b", capsys, BLOCKED_DEFAULT))
    monkeypatch.delenv("FOXY_SYSTEM_ID")
    on_decorator = {"svc.py": f'''
from foxy_audit import FoxyClient
fx = FoxyClient()
@fx.audit("default", mode="block", system_id="{SYSTEM}")
def a(p): return p
@fx.audit("default", mode="block", system_id=current_system())
def b(p): return p
'''}
    assert "INT-010" not in _ids(_run(tmp_path / "c", capsys, on_decorator))


# ── 1b · R6: what FoxyClient corrects after `FoxyConfig.resolve`, by its own function ──────────────────────────

def test_an_unusable_foxy_system_id_is_set_aside_as_the_client_sets_it_aside(tmp_path, capsys, monkeypatch):
    """R6 · FoxyClient clears a FOXY_SYSTEM_ID the ledger would refuse, so every record goes without one."""
    monkeypatch.setenv("FOXY_SYSTEM_ID", "not-a-uuid")
    report = _run(tmp_path, capsys, BLOCKED_DEFAULT)
    assert "INT-010" in _ids(report)
    assert report["audited_functions"][0]["system_id"] == "not set"
    assert report["machine"]["system_id"].startswith("not set")
    monkeypatch.setenv("FOXY_SYSTEM_ID", SYSTEM)
    assert "INT-010" not in _ids(_run(tmp_path / "b", capsys, BLOCKED_DEFAULT))


def test_foxy_audit_required_with_no_api_key_is_off_as_the_client_turns_it_off(tmp_path, capsys, monkeypatch):
    """R6 · with no API key nothing is sent, so FoxyClient sets FOXY_AUDIT_REQUIRED aside."""
    monkeypatch.setenv("FOXY_AUDIT_REQUIRED", "on")
    report = _run(tmp_path, capsys, GDPR_BLOCKED)
    assert "INT-005" in _ids(report)
    assert report["audited_functions"][0]["audit_required"] == "off"
    assert report["machine"]["audit_required"].startswith("off")
    monkeypatch.setenv("FOXY_API_KEY", "k-test")
    assert "INT-005" not in _ids(_run(tmp_path / "b", capsys, GDPR_BLOCKED))


def test_a_key_given_in_code_keeps_audit_required_on(tmp_path, capsys, monkeypatch):
    """R6 · a client given its key in code has a key, though this machine has none: FOXY_AUDIT_REQUIRED stays
    on for it. Found by falsification: without this, dropping the placeholder the key stands in by left every
    test green."""
    monkeypatch.setenv("FOXY_AUDIT_REQUIRED", "on")
    files = {"svc.py": KEY_IN_CODE["svc.py"].replace('@fx.audit("hipaa")', '@fx.audit("gdpr", mode="block")')}
    report = _run(tmp_path, capsys, files)
    assert "INT-005" not in _ids(report)
    assert report["audited_functions"][0]["audit_required"] == "on"


def test_the_client_and_the_inspector_make_their_corrections_by_one_function(tmp_path, capsys, monkeypatch):
    """R6 · one copy: FoxyClient's construction and the Inspector's context both call it."""
    from foxy_audit import client as client_module
    calls = []
    real = client_module._corrected_config
    monkeypatch.setattr(client_module, "_corrected_config", lambda *a, **k: calls.append(1) or real(*a, **k))
    client_module.FoxyClient()                  # no API key here: it sends nothing and writes nothing
    assert len(calls) == 1
    _run(tmp_path, capsys, BLOCKED_DEFAULT)
    assert len(calls) == 2, "one context, read once"


def test_setup_findings_need_an_audited_function(tmp_path, capsys, monkeypatch):
    """A project that audits nothing is told about its unaudited calls, not about settings no call uses."""
    monkeypatch.setenv("FOXY_RESPONSE_SCAN", "off")
    assert _ids(_run(tmp_path, capsys, UNAUDITED_CALL)) == {"COV-001"}


# ── 2 · the policy in force (INS-9) ────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("decorator, env, client, want", [
    ('mode="block"', {}, "", {"value": "block", "source": "decorator"}),
    ("", {"FOXY_MODE": "redact"}, "", {"value": "redact", "source": "FOXY_MODE"}),
    ("", {}, 'mode="redact"', {"value": "redact", "source": "client"}),
    ("", {}, "", {"value": "observe", "source": "default"}),
])
def test_the_mode_and_where_it_comes_from(tmp_path, capsys, monkeypatch, decorator, env, client, want):
    _known_workspace(monkeypatch)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    files = {"svc.py": f'''
from foxy_audit import FoxyClient
fx = FoxyClient({client})
@fx.audit("HIPAA", {decorator})
def ask(p): return p
'''}
    [fn] = _run(tmp_path, capsys, files)["audited_functions"]
    assert fn["mode"] == want
    assert fn["policy"] == {"written": "HIPAA", "in_force": "hipaa"}
    assert fn["checks"] == ["injection", "secrets", "phi"]
    assert fn["checks_before_the_call"] is (want["value"] != "observe")
    assert fn["ruleset_version"] == ruleset.CURRENT_VERSION


def test_a_workspace_fills_an_unset_mode_from_its_cache(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("FOXY_API_KEY", "k-test")
    _org_cache("redact")
    report = _run(tmp_path, capsys, HIPAA_OBSERVE)
    assert report["audited_functions"][0]["mode"] == {"value": "redact", "source": "workspace"}
    assert report["machine"]["workspace_mode"].startswith("redact")


UNKNOWN = "not known on this machine"


def test_an_unknown_workspace_is_not_no_workspace(tmp_path, capsys, monkeypatch):
    """R9 · the reviewer's case: a key set in code, a hipaa policy with no mode, and a cached block for this
    machine's key. The workspace that client reaches is not known here, and a block there would tighten the mode,
    so the mode is not known and INT-003 is not raised. The same when this machine has no API key at all."""
    monkeypatch.setenv("FOXY_API_KEY", "k-test")
    _org_cache("block")
    report = _run(tmp_path, capsys, KEY_IN_CODE)
    assert "INT-003" not in _ids(report)
    [fn] = report["audited_functions"]
    assert fn["mode"]["value"] == UNKNOWN and "set in code" in fn["mode"]["why"]
    assert fn["checks_before_the_call"] == UNKNOWN
    monkeypatch.delenv("FOXY_API_KEY")
    report = _run(tmp_path / "b", capsys, HIPAA_OBSERVE)
    assert "INT-003" not in _ids(report)
    assert report["audited_functions"][0]["mode"]["value"] == UNKNOWN
    html = (tmp_path / "report" / "report.html").read_text(encoding="utf-8")
    assert "FOXY_API_KEY" in html, "the report says why"


def test_an_unknown_workspace_that_could_not_change_the_mode(tmp_path, capsys):
    """R9 · every value the workspace could hold gives block, so block is the answer, from the decorator."""
    blocked = {"svc.py": HIPAA_OBSERVE["svc.py"].replace('policy="hipaa"', 'policy="hipaa", mode="block"')}
    [fn] = _run(tmp_path, capsys, blocked)["audited_functions"]
    assert fn["mode"] == {"value": "block", "source": "decorator"}
    assert fn["checks_before_the_call"] is True


def test_a_cached_none_set_is_a_real_answer(tmp_path, capsys, monkeypatch):
    """R9 · green at c6440f8c by design: a workspace that said "none set" is known, and observe stays observe."""
    _known_workspace(monkeypatch)
    report = _run(tmp_path, capsys, HIPAA_OBSERVE)
    assert "INT-003" in _ids(report)
    assert report["audited_functions"][0]["mode"] == {"value": "observe", "source": "default"}


def test_foxy_org_policy_off_is_a_known_answer(tmp_path, capsys, monkeypatch):
    """R13 · FoxyClient takes no org-policy argument, so FOXY_ORG_POLICY=0 is the whole answer, even for a client
    whose key is set in code: no workspace, so observe, and a high INT-003."""
    monkeypatch.setenv("FOXY_ORG_POLICY", "0")
    monkeypatch.setenv("K", "k-test")
    files = {"svc.py": '''
import os
from foxy_audit import FoxyClient
client = FoxyClient(api_key=os.environ["K"])
@client.audit("hipaa")
def ask(p): return p
'''}
    report = _run(tmp_path, capsys, files)
    assert report["audited_functions"][0]["mode"] == {"value": "observe", "source": "default"}
    assert [f["severity"] for f in report["findings"] if f["id"] == "INT-003"] == ["high"]


def _would_raise_from_the_defaults(monkeypatch) -> pathlib.Path:
    """This machine's default spool at 9 of 10, an empty key file beside it and a cached "none set": read, they
    raise INT-006, INT-004 and (for hipaa with no mode) INT-003."""
    monkeypatch.setenv("FOXY_API_KEY", "k-test")
    monkeypatch.setenv("FOXY_SPOOL_MAX_ROWS", "10")
    _spool_rows(9, "k-test")
    key_file = pathlib.Path(sidecar.default_key_path(os.environ["FOXY_SPOOL_PATH"]))
    key_file.write_text("", encoding="utf-8")
    _org_cache(None)
    return key_file


@pytest.mark.parametrize("args, want", [
    ("spool_path=pick()", set()),                                        # the spool, its cache and the key file
    ("**settings", set()),                                               # everything, the mode too
    ("commitment_key_path=pick()", {"INT-003", "INT-006"}),              # the key file only
    ("spool_path=pick(), commitment_key_path=KEY_FILE", {"INT-004"}),    # a literal path is read as given
])
def test_a_path_set_at_run_time_is_not_read(tmp_path, capsys, monkeypatch, args, want):
    """R14 · a computed `spool_path=` makes the spool, the workspace cache beside it and the default key file "set
    at run time"; a computed `commitment_key_path=` the key file. Nothing at the default paths answers for them."""
    key_file = _would_raise_from_the_defaults(monkeypatch)
    control = _ids(_run(tmp_path / "control", capsys, HIPAA_OBSERVE))
    assert {"INT-003", "INT-004", "INT-006"} <= control, "the defaults raise all three when read"
    files = {"svc.py": f'''
from foxy_audit import FoxyClient
fx = FoxyClient({args.replace("KEY_FILE", repr(str(key_file)))})
@fx.audit("hipaa")
def ask(p): return p
'''}
    assert _ids(_run(tmp_path / "p", capsys, files)) & {"INT-003", "INT-004", "INT-006"} == want


def test_a_policy_set_at_run_time_is_said_so_never_guessed(tmp_path, capsys):
    files = {"svc.py": '''
import foxy_audit as foxy
@foxy.audit(policy=TAG, mode="block")
def ask(p): return p
'''}
    [fn] = _run(tmp_path, capsys, files)["audited_functions"]
    assert fn["policy"] == "set at run time" and fn["checks"] == "set at run time"


# ── 3 · the report (INS-9, A1.9) ───────────────────────────────────────────────────────────────────────────────

def test_the_json_report_shape(tmp_path, capsys):
    report = _run(tmp_path, capsys, {**UNAUDITED_CALL, **{"b.py": HIPAA_OBSERVE["svc.py"]}})
    assert report["schema"] == "foxy-inspect-v1"
    # L59 (6.7, A1.6) · `while_it_ran`: what programs here recorded with FOXY_INSPECT=deep, newest first.
    # L73 (f6-security-holes.md, D-h) · `code_check`: the code check's state, additive to foxy-inspect-v1.
    # L74 (Amendment 8, B8) · `library_check`: the library check's state, additive too.
    # L75 (f7-answer-safety.md, 4.2 C) · `answer_paths`: where the AI's answers go, integers only, additive too.
    # L81 (f7-answer-safety.md, Amendment 33.3) · `inputs`: what goes into the AI, integers only, additive too.
    assert set(report) == {"schema", "sdk_version", "ruleset_version", "generated_at", "root", "summary",
                           "findings", "audited_functions", "coverage", "machine", "while_it_ran", "code_check",
                           "library_check", "answer_paths", "inputs"}
    assert report["while_it_ran"] == []
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", report["generated_at"])
    s = report["summary"]
    assert s["findings"] == len(report["findings"]) == s["high"] + s["medium"] + s["low"]
    order = {"high": 0, "medium": 1, "low": 2}
    assert [order[f["severity"]] for f in report["findings"]] == sorted(order[f["severity"]] for f in report["findings"])
    for f in report["findings"]:
        assert set(f) == {"id", "severity", "title", "explanation", "fix", "rows", "where", "source", "count"}
        assert all(set(r) == {"id", "regime", "clause"} for r in f["rows"]), "a row is its id, regime and clause"
    assert report["coverage"]["ai_calls"] == 1 and report["coverage"]["unaudited"] == 1
    assert "getattr" in report["coverage"]["limit"] and "Bedrock" in report["coverage"]["limit"]


def test_the_html_report_is_one_quiet_file(tmp_path, capsys):
    files = {"svc.py": '''
import foxy_audit as foxy
@foxy.audit(policy="<b>bold</b>")
def ask(p): return p
'''}
    _run(tmp_path, capsys, {**files, **{"c.py": UNAUDITED_CALL["svc.py"]}})
    html = (tmp_path / "report" / "report.html").read_text(encoding="utf-8")
    assert "<script" not in html.lower() and "<link" not in html.lower() and "@import" not in html
    assert not re.search(r"\b(?:src|href)\s*=\s*[\"']?(?:https?:)?//", html, re.I), "no network fetch of any kind"
    assert not re.search(r"url\((?![\"']?data:)", html), "every url() is a data: URI"
    assert "prefers-color-scheme: dark" in html
    assert re.search(r"@font-face\s*\{[^}]*Poppins[^}]*data:font/woff2;base64,", html)
    assert "<b>bold</b>" not in html and "&lt;b&gt;bold&lt;/b&gt;" in html
    for section in ("Findings", "Policy in force", "Coverage", "This machine", "What this report is not"):
        assert f">{section}<" in html, section


def test_the_report_folder_is_the_owners_and_ignored_by_git(tmp_path, capsys, monkeypatch):
    """Owner-only before a file takes its name, never by a name that can have become a link (L59 rework 2, Q17). On
    POSIX each new file is 0600 from `mkstemp` and nothing is changed by name afterwards. On Windows the spool's
    owner-only access list is set on the new file by its own name while this process still holds it open, when no
    one can rename or delete it (measured: WinError 32), before a byte is written."""
    secured = []

    def spy(path):
        try:
            os.rename(path, path + ".moved")
        except PermissionError:
            held = True
        else:
            os.rename(path + ".moved", path)
            held = False
        if pathlib.Path(path).parent == folder:
            secured.append((pathlib.Path(path).name, held, os.path.getsize(path)))
    folder = tmp_path / "report"
    monkeypatch.setattr(spool, "_restrict_to_owner_windows", spy)
    _run(tmp_path, capsys, BLOCKED_DEFAULT)
    assert (folder / ".gitignore").read_text(encoding="utf-8") == "*\n"
    if sys.platform != "win32":
        assert secured == []
        return
    assert all(name.endswith(".part") and held and size == 0 for name, held, size in secured), secured
    assert {name[1:].rsplit(".", 2)[0] for name, _, _ in secured} == {".gitignore", "report.json", "report.html"}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
def test_the_report_files_are_0600_in_a_0700_folder(tmp_path, capsys):
    _run(tmp_path, capsys, BLOCKED_DEFAULT)
    folder = tmp_path / "report"
    assert folder.stat().st_mode & 0o777 == 0o700
    assert {p.name: p.stat().st_mode & 0o777 for p in folder.iterdir()} == {
        "report.json": 0o600, "report.html": 0o600, ".gitignore": 0o600}


def test_the_default_folder_is_dot_foxy_inspect_in_the_working_folder(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("FOXY_INSPECT_REPORT")
    monkeypatch.chdir(tmp_path)
    code, out, _ = _inspect(capsys, _project(tmp_path, BLOCKED_DEFAULT))
    assert code == 0 and (tmp_path / ".foxy-inspect" / "report.json").exists()
    assert str(tmp_path / ".foxy-inspect" / "report.html") in out


# ── 3b · R2: never write through a link ───────────────────────────────────────────────────────────────────────

def _keep(tmp_path) -> pathlib.Path:
    """A folder holding a file a link could point the report at."""
    keep = tmp_path / "keep"
    keep.mkdir()
    (keep / "authorized_keys").write_bytes(b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIcanary owner@host\n")
    return keep


def _state(folder: pathlib.Path) -> dict:
    """Names, sizes, bytes and modes: everything a write through a link could change."""
    out = {".": stat.S_IMODE(folder.stat().st_mode)}
    for p in sorted(folder.iterdir()):
        st = p.stat()
        out[p.name] = (st.st_size, p.read_bytes(), stat.S_IMODE(st.st_mode))
    return out


def _symlink(target: pathlib.Path, link: pathlib.Path) -> None:
    try:
        os.symlink(target, link, target_is_directory=target.is_dir())
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"this machine cannot make a symbolic link ({type(exc).__name__}); WSL runs this test")


def _refused(capsys, tmp_path) -> tuple[str, str]:
    code, out, err = _inspect(capsys, _project(tmp_path, BLOCKED_DEFAULT))
    assert code == 2, (out, err)
    assert len(err.strip().splitlines()) == 1 and "link" in err, err
    assert "Report:" not in out
    return out, err


@pytest.mark.parametrize("linked", ["the folder", "report.json"])
def test_the_report_is_never_written_through_a_link(tmp_path, capsys, linked):
    """R2 · a committed `.foxy-inspect` (or `report.json`) that links elsewhere is refused: exit 2, one line, and
    the file it points at stays byte for byte the same."""
    keep = _keep(tmp_path)
    folder = tmp_path / "report"
    if linked == "the folder":
        _symlink(keep, folder)
    else:
        folder.mkdir()
        _symlink(keep / "authorized_keys", folder / "report.json")
    before = _state(keep)
    _refused(capsys, tmp_path)
    assert _state(keep) == before
    if linked == "report.json":
        assert sorted(os.listdir(folder)) == ["report.json"], "nothing written beside it"


@pytest.mark.skipif(sys.platform != "win32", reason="a junction is Windows'")
def test_the_report_is_never_written_through_a_junction(tmp_path, capsys):
    """R2 · a junction needs no privilege to make, so it is the link a Windows checkout can carry."""
    import _winapi
    keep = _keep(tmp_path)
    _winapi.CreateJunction(str(keep), str(tmp_path / "report"))
    before = _state(keep)
    _refused(capsys, tmp_path)
    assert _state(keep) == before


@pytest.mark.parametrize("name, foreign", [
    (".gitignore", b"*.pyc\n.venv/\n"),
    ("report.json", b'{"name": "my build report"}\n'),
    ("report.html", b"<!doctype html><title>My coverage</title>\n"),
])
def test_a_file_the_command_did_not_write_is_never_replaced(tmp_path, capsys, name, foreign):
    """R11 · `FOXY_INSPECT_REPORT=.` once replaced a project's own `.gitignore` with `*`. Each of the three files
    must be absent or the Inspector's own; otherwise exit 2, one line naming it, nothing written."""
    folder = tmp_path / "report"
    folder.mkdir()
    (folder / name).write_bytes(foreign)
    code, out, err = _inspect(capsys, _project(tmp_path, BLOCKED_DEFAULT))
    assert code == 2 and len(err.strip().splitlines()) == 1 and name in err, (out, err)
    assert sorted(os.listdir(folder)) == [name] and (folder / name).read_bytes() == foreign


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes (WSL runs it)")
def test_an_existing_folder_keeps_its_mode(tmp_path, capsys):
    """R11 · only a folder the command makes is made 0700: `FOXY_INSPECT_REPORT=/tmp` must not narrow `/tmp`."""
    folder = tmp_path / "report"
    folder.mkdir()
    os.chmod(folder, 0o755)
    assert _inspect(capsys, _project(tmp_path, BLOCKED_DEFAULT))[0] == 0
    assert stat.S_IMODE(folder.stat().st_mode) == 0o755 and (folder / "report.json").exists()


def test_a_second_run_rewrites_the_inspectors_own_folder(tmp_path, capsys):
    """R11 · green at b56f061e by design: the command's own three files are replaced on every run."""
    first, second = _project(tmp_path, UNAUDITED_CALL, "one"), _project(tmp_path, BLOCKED_DEFAULT, "two")
    assert _inspect(capsys, first)[0] == 0
    assert _inspect(capsys, second)[0] == 0
    assert _report()["root"] == str(second)
    assert str(second) in (tmp_path / "report" / "report.html").read_text(encoding="utf-8")


def _unwritten(capsys, tmp_path, where: pathlib.Path) -> str:
    code, out, err = _inspect(capsys, _project(tmp_path, BLOCKED_DEFAULT))
    assert code == 2, "exit 1 is --fail-on's alone"
    assert len(err.strip().splitlines()) == 1 and str(where) in err and "Traceback" not in err, err
    return err


def test_a_file_where_the_report_folder_should_be_is_exit_2(tmp_path, capsys, monkeypatch):
    """R12 · `FOXY_INSPECT_REPORT` naming a file ended in a traceback and exit 1."""
    path = tmp_path / "not-a-folder"
    path.write_text("mine\n", encoding="utf-8")
    monkeypatch.setenv("FOXY_INSPECT_REPORT", str(path))
    _unwritten(capsys, tmp_path, path)
    assert path.read_text(encoding="utf-8") == "mine\n"


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="POSIX modes, as a user (WSL runs it)")
@pytest.mark.parametrize("locked", ["the folder", "its parent"])
def test_a_folder_the_user_cannot_write_is_exit_2(tmp_path, capsys, monkeypatch, locked):
    """R12 · a PermissionError is one plain line and exit 2. "the folder": at b56f061e `write` chmodded the
    existing folder to 0700 and then succeeded (R11's defect); "its parent": `makedirs` fails, R12's alone."""
    if locked == "the folder":
        folder = guarded = tmp_path / "report"
        folder.mkdir()
    else:
        guarded = tmp_path / "locked"
        guarded.mkdir()
        folder = guarded / "report"
        monkeypatch.setenv("FOXY_INSPECT_REPORT", str(folder))
    os.chmod(guarded, 0o500)
    try:
        _unwritten(capsys, tmp_path, folder)
    finally:
        os.chmod(guarded, 0o700)
    assert os.listdir(guarded) == []


def test_a_link_made_after_the_checks_is_refused_as_the_file_takes_its_name(tmp_path, capsys, monkeypatch):
    """R2 · a link that appears after the checks (a race) is never followed and never replaced. Each file is written
    to a new file beside it (L59 rework 1, Q7), and just before that file takes the name the module's own link test,
    `_is_link`, is asked again (L59 rework 2, Q18): it sees a symbolic link, and on Windows a junction, which
    `os.path.islink` does not. Forced here: the link is made at report.json as its new file is created, after
    every check has passed. A symbolic link on POSIX (WSL runs it), a junction on Windows."""
    import tempfile
    keep = _keep(tmp_path)
    folder = tmp_path / "report"
    at = folder / "report.json"
    real = tempfile.mkstemp

    def mkstemp(*args, **kwargs):
        made = real(*args, **kwargs)
        if kwargs.get("prefix") == ".report.json.":
            if sys.platform == "win32":
                import _winapi
                _winapi.CreateJunction(str(keep), str(at))
            else:
                _symlink(keep / "authorized_keys", at)
        return made
    monkeypatch.setattr(tempfile, "mkstemp", mkstemp)
    before = _state(keep)
    _, err = _refused(capsys, tmp_path)
    assert f"{at} {inspector_report.LINK}" in err, err
    assert _state(keep) == before
    assert inspector_report._is_link(str(at)), "the link is left where it was made"
    assert not [p for p in os.listdir(folder) if p.endswith(".part")], "no new file is left"


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows tries a rename again (L59 rework 2, Q14)")
def test_a_link_made_while_a_rename_is_tried_again_is_refused(tmp_path, monkeypatch):
    """R2 with Q14's retry: the link test is asked before each try, not once before the first. Forced: the first try
    fails as a rename onto a file another program holds open fails, and a junction is made at the name before the
    next try, which is refused rather than tried against the junction."""
    import _winapi
    keep = _keep(tmp_path)
    folder = tmp_path / "report"
    folder.mkdir()
    at = folder / "run.json"
    at.write_text("old\n", encoding="utf-8")
    real, tries = os.replace, []

    def replace(src, dst):
        tries.append(dst)
        if len(tries) == 1:
            os.unlink(at)
            _winapi.CreateJunction(str(keep), str(at))
            raise PermissionError(13, "The process cannot access the file because it is being used by another "
                                      "process")
        return real(src, dst)
    monkeypatch.setattr(os, "replace", replace)
    before = _state(keep)
    with pytest.raises(inspector_report.NotWritten) as caught:
        inspector_report._write_private(str(at), "new\n")
    assert (caught.value.path, caught.value.why) == (str(at), inspector_report.LINK)
    assert len(tries) == 1, "the junction was refused before a second try"
    assert _state(keep) == before
    assert not [p for p in os.listdir(folder) if p.endswith(".part")], "no new file is left"


# ── 4 · the command: the terminal, the flags, the exit codes ──────────────────────────────────────────────────

def test_the_terminal_summary(tmp_path, capsys):
    code, out, _ = _inspect(capsys, _project(tmp_path, {**UNAUDITED_CALL, **{"b.py": HIPAA_OBSERVE["svc.py"]}}))
    assert code == 0
    assert out.splitlines()[0] == "Foxy Audit · inspect"
    report = _report(tmp_path)
    s = report["summary"]
    assert _summary(s) in out
    for f in report["findings"]:
        assert f["id"] in out


def test_no_finding_says_so(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("FOXY_SYSTEM_ID", SYSTEM)
    code, out, _ = _inspect(capsys, _project(tmp_path, BLOCKED_DEFAULT))
    assert code == 0 and "0 findings." in out


@pytest.mark.parametrize("files, level, want", [
    (UNAUDITED_CALL, "high", 1), (BLOCKED_DEFAULT, "high", 0), (BLOCKED_DEFAULT, "medium", 0),
    (BLOCKED_DEFAULT, "low", 1),
])
def test_fail_on_exits_1_at_or_above_the_level(tmp_path, capsys, files, level, want):
    code, _, _ = _inspect(capsys, _project(tmp_path, files), "--fail-on", level)
    assert code == want


def test_fail_on_counts_a_severity_this_version_does_not_know(tmp_path, capsys):
    """R10 · `--last` may read a report a newer version wrote: a severity this one does not rank meets every bar,
    rather than stopping the command with a KeyError."""
    assert _inspect(capsys, _project(tmp_path, BLOCKED_DEFAULT))[0] == 0
    path = tmp_path / "report" / "report.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["findings"][0]["severity"] = "critical"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert _inspect(capsys, "--last", "--fail-on", "high")[0] == 1


def test_one_severity_order_the_catalogues():
    """R10 · the catalogue's order is the only one: the command, the run and the page import it."""
    from foxy_audit.inspector import catalogue
    assert {f.severity for f in catalogue.CATALOGUE} <= set(catalogue.SEVERITIES)
    package = pathlib.Path(cli.__file__).parent
    for rel in ("cli.py", "inspector/__init__.py", "inspector/output.py", "inspector/runtime.py"):
        tree = ast.parse((package / rel).read_text(encoding="utf-8"))
        spelled = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant)} & set(catalogue.SEVERITIES)
        assert not spelled, f"{rel} spells {sorted(spelled)}: import catalogue.SEVERITIES"


def test_other_commands_do_not_load_the_scan():
    """R19 · `--fail-on`'s choices come from the catalogue, and loading it must not load the scan and the page:
    `foxy doctor`, `foxy check` and `foxy spool` would pay for them, and anything that stopped the Inspector from
    importing would stop every command. A fresh interpreter, so nothing this process loaded counts."""
    src = str(pathlib.Path(cli.__file__).resolve().parents[1])
    code = ("import sys\nfrom foxy_audit import cli\n"
            "try:\n    cli.main(['check', '--help'])\nexcept SystemExit:\n    pass\n"
            "print(sorted(m for m in sys.modules if m.startswith('foxy_audit.inspector')))\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("FOXY_")}
    env.update(PYTHONPATH=src, PYTHONIOENCODING="utf-8")
    r = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip().splitlines()[-1] == "['foxy_audit.inspector', 'foxy_audit.inspector.catalogue']"


def test_usage_errors_exit_2(tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["inspect", "--fail-on", "critical"])
    assert exc.value.code == 2
    capsys.readouterr()
    assert _inspect(capsys, tmp_path / "no-such-folder")[0] == 2
    (tmp_path / "file.py").write_text("x = 1\n", encoding="utf-8")
    assert _inspect(capsys, tmp_path / "file.py")[0] == 2
    assert not (tmp_path / "report" / "report.json").exists()


def test_json_prints_the_report(tmp_path, capsys):
    code, out, _ = _inspect(capsys, _project(tmp_path, UNAUDITED_CALL), "--json")
    assert code == 0
    assert json.loads(out) == _report(tmp_path)


def test_last_prints_the_last_summary_without_scanning(tmp_path, capsys):
    assert _inspect(capsys, "--last")[0] == 2, "no report yet"
    root = _project(tmp_path, UNAUDITED_CALL)
    _inspect(capsys, root)
    (root / "svc.py").unlink()
    code, out, _ = _inspect(capsys, "--last")
    assert code == 0 and "1 finding: 1 high, 0 medium, 0 low" in out and "COV-001" in out
    code, out, _ = _inspect(capsys, "--last", "--json")
    assert code == 0 and json.loads(out)["findings"][0]["id"] == "COV-001"


# ── 5 · what it never does ────────────────────────────────────────────────────────────────────────────────────

def _snapshot(*roots: pathlib.Path, skip: pathlib.Path) -> dict:
    """Every file's name, size and bytes."""
    out = {}
    for root in roots:
        for p in sorted(root.rglob("*")):
            if p.is_file() and skip not in p.parents:
                out[str(p)] = (p.stat().st_size, hashlib.sha256(p.read_bytes()).hexdigest())
    return out


def test_it_writes_nothing_outside_its_report_folder(tmp_path, capsys, monkeypatch):
    """A1.8 · the project tree, HOME and the spool's folder are the same before and after (names, sizes, bytes):
    with a spool of this version holding rows, its org cache and a key file in place, every one is read and none
    is written (the spool is opened the way `foxy doctor` opens it). R8: a spool an older SDK wrote is the case
    below."""
    spool_dir = tmp_path / "spooldir"
    spool_dir.mkdir()
    monkeypatch.setenv("FOXY_SPOOL_PATH", str(spool_dir / "spool.sqlite3"))
    monkeypatch.setenv("FOXY_API_KEY", "k-test")
    _spool_rows(3, "k-test")
    _org_cache("block")
    sidecar.load_or_create_key(sidecar.default_key_path(str(spool_dir / "spool.sqlite3")))
    root = _project(tmp_path, {**HIPAA_OBSERVE, **{"b.py": UNAUDITED_CALL["svc.py"]}})
    home = pathlib.Path(os.environ["HOME"])
    before = _snapshot(root, home, spool_dir, skip=tmp_path / "report")
    assert _inspect(capsys, root)[0] == 0
    assert _snapshot(root, home, spool_dir, skip=tmp_path / "report") == before


_ROW = "SELECT event_id, endpoint, api_key, client_id, client_seq, payload FROM spool_events ORDER BY event_id"


def _spool_before_1_15_0(path: pathlib.Path, n: int, key: str) -> None:
    """A spool as an SDK before 1.15.0 left it: the oldest the suite builds (test_delivery_health's schema)."""
    conn = sqlite3.connect(str(path))
    try:
        conn.executescript("""
            CREATE TABLE spool_events (
                event_id TEXT PRIMARY KEY, endpoint TEXT NOT NULL, api_key TEXT NOT NULL, client_id TEXT NOT NULL,
                client_seq INTEGER NOT NULL, payload TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at REAL NOT NULL DEFAULT 0, last_error TEXT);""")
        for i in range(n):
            conn.execute("INSERT INTO spool_events(event_id, endpoint, api_key, client_id, client_seq, payload) "
                         "VALUES (?, ?, ?, ?, ?, ?)",
                         (f"e{i}", "https://app.foxyaudit.tech/v1/logs/batch", key, "c-test", i + 1,
                          json.dumps({"event_id": f"e{i}", "client_id": "c-test"})))
        conn.commit()
    finally:
        conn.close()


def _read(path: pathlib.Path, sql: str) -> list:
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


def test_on_a_spool_an_older_sdk_wrote_it_finishes_the_upgrade_and_keeps_every_row(tmp_path, capsys, monkeypatch):
    """R8, measured at c6440f8c on this laptop and under WSL (2026-11-11): one run against a spool an SDK before
    1.15.0 wrote makes the schema changes the program's next start would make, as `foxy doctor` does. It adds four
    columns, four tables and four indexes (12,288 bytes to 61,440), writes each row's key fingerprint
    (`key_ref`), and on POSIX narrows the file to its owner (0644 to 0600). Every row stays, no key is blanked, and
    no -wal or -shm file is left. Green at c6440f8c by design: it pins what the words now say."""
    spool_dir = tmp_path / "old"
    spool_dir.mkdir()
    path = spool_dir / "spool.sqlite3"
    monkeypatch.setenv("FOXY_SPOOL_PATH", str(path))
    monkeypatch.setenv("FOXY_API_KEY", "k-test")
    _spool_before_1_15_0(path, 3, "k-old")
    rows = _read(path, _ROW)
    assert _inspect(capsys, _project(tmp_path, BLOCKED_DEFAULT))[0] == 0
    # Listed before this test reads the file: a read-only connection of its own leaves -wal and -shm behind.
    assert sorted(p.name for p in spool_dir.iterdir()) == ["spool.sqlite3"], "no -wal or -shm left behind"
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert _read(path, _ROW) == rows, "every row kept as it was, and no key blanked"
    columns = {r[1] for r in _read(path, "PRAGMA table_info(spool_events)")}
    assert {"enqueued_at", "leased_until", "leased_by", "key_ref"} <= columns
    assert all(ref for (ref,) in _read(path, "SELECT key_ref FROM spool_events"))


@needs_checkout
def test_the_words_say_what_opening_an_older_spool_writes():
    """R8 · "writes nothing" was untrue on a spool an older SDK wrote; the docstring and the chapter say what the
    measurement above shows."""
    from foxy_audit import inspector
    chapter = (REPO / "docs" / "sdk" / "inspector.md").read_text(encoding="utf-8")
    for where, text in (("run()", inspector.run.__doc__), ("inspector.md", chapter)):
        assert "writes nothing" not in text and "and nothing more" not in text, where
        assert "finishes the upgrade" in text, where


def test_each_client_is_read_once(tmp_path, capsys, monkeypatch):
    """R10 · the workspace's cache and the spool's readout once per client, however many functions it audits, and
    the environment's reused for This machine."""
    monkeypatch.setenv("FOXY_API_KEY", "k-test")
    _org_cache("redact")
    _spool_rows(2, "k-test")
    counts = {"cached": 0, "health": 0}
    real_cached, real_health = org_policy.cached, dispatch.health

    def cached(cfg):
        counts["cached"] += 1
        return real_cached(cfg)

    def health(cfg=None):
        counts["health"] += 1
        return real_health(cfg)
    monkeypatch.setattr(org_policy, "cached", cached)
    monkeypatch.setattr(dispatch, "health", health)
    files = {"svc.py": '''
import foxy_audit as foxy
from foxy_audit import FoxyClient
fx = FoxyClient(mode="block")
@foxy.audit("hipaa")
def a(p): return p
@foxy.audit("gdpr")
def b(p): return p
@foxy.audit("default")
def c(p): return p
@fx.audit("hipaa")
def d(p): return p
@fx.audit("gdpr")
def e(p): return p
'''}
    _run(tmp_path, capsys, files)
    assert counts == {"cached": 2, "health": 2}, "two clients: the environment's and fx"


def test_it_opens_no_socket(tmp_path, capsys, monkeypatch):
    tried = []

    def refuse(*a, **k):
        tried.append(a[:2])
        raise OSError("the Inspector must not use the network")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setenv("FOXY_API_KEY", "k-test")
    monkeypatch.setenv("FOXY_BACKEND_URL", "https://app.foxyaudit.tech")
    assert _inspect(capsys, _project(tmp_path, {**HIPAA_OBSERVE, **{"b.py": UNAUDITED_CALL["svc.py"]}}))[0] == 0
    assert tried == []


def test_the_canary_never_leaves_except_as_a_file_and_line(tmp_path, capsys, monkeypatch, caplog):
    """CB-5, the part L58 reaches: a marker in prompt literals, in keys given in code and in the environment never
    appears in the report, the JSON, the terminal or a log line; a marker in a file's name appears only as that
    file's location."""
    prompt_mark, key_mark, env_mark, path_mark = "PRM-c4n4ry-91", "KEY-c4n4ry-92", "ENV-c4n4ry-93", "pathc4n4ry94"
    caplog.set_level(logging.DEBUG)
    monkeypatch.setenv("FOXY_API_KEY", env_mark)
    monkeypatch.setenv("FOXY_COMMITMENT_KEY", env_mark)
    monkeypatch.setenv("FOXY_SYSTEM_PROMPT", env_mark)
    _org_cache(None)                    # R9 · a known workspace, so INT-003's source text is reached too
    files = {
        "svc.py": f'''
import foxy_audit as foxy
from foxy_audit import FoxyClient
from openai import OpenAI
client = OpenAI()
fx = FoxyClient(api_key="{key_mark}", commitment_key="{key_mark}")
@foxy.audit(policy="hipaa")
def ask(p):
    return client.chat.completions.create(model="m", messages=[{{"role": "user", "content": "{prompt_mark}"}}])
@fx.audit("gdpr")
def ask2(p):
    return client.chat.completions.create(model="m", messages="{prompt_mark}")
def loose(p):
    return client.chat.completions.create(model="m", messages="{prompt_mark} " + p)
''',
        f"app/{path_mark}.py": f'''
from openai import OpenAI
OpenAI().chat.completions.create(model="m", messages="{prompt_mark}")
''',
    }
    code, out, err = _inspect(capsys, _project(tmp_path, files))
    html = (tmp_path / "report" / "report.html").read_text(encoding="utf-8")
    raw = (tmp_path / "report" / "report.json").read_text(encoding="utf-8")
    logs = "\n".join(r.getMessage() for r in caplog.records)
    assert code == 0 and {"INT-003", "INT-004", "COV-001"} <= _ids(json.loads(raw))
    for mark in (prompt_mark, key_mark, env_mark):
        for where, text in (("stdout", out), ("stderr", err), ("html", html), ("json", raw), ("logs", logs)):
            assert mark not in text, f"{mark} reached the {where}"
    located = rf"app/{path_mark}\.py:\d+"
    for where, text in (("stdout", out), ("html", html)):
        assert len(re.findall(path_mark, text)) == len(re.findall(located, text)), f"{where}: not as a location"
    files_named = [w["file"] for f in json.loads(raw)["findings"] for w in f["where"]]
    assert raw.count(path_mark) == files_named.count(f"app/{path_mark}.py")


@pytest.mark.parametrize("branch", ["api_key", "setting", "file", "file_without_key", "to_make"])
def test_no_key_reaches_the_report_from_any_key_source(tmp_path, capsys, monkeypatch, branch):
    """Falsification found the canary above reached one branch of the key-source answer only: every branch is run
    here with a marked API key, a marked commitment key and, where the branch has one, a real key file."""
    api, own = "API-c4n4ry-95-0123456789", "OWN-c4n4ry-96-0123456789abcdef0123"
    monkeypatch.setenv("FOXY_API_KEY", api)
    if branch in ("api_key", "setting"):
        monkeypatch.setenv("FOXY_COMMITMENT_KEY", api if branch == "api_key" else own)
    key_file = pathlib.Path(sidecar.default_key_path(os.environ["FOXY_SPOOL_PATH"]))
    key_file.parent.mkdir(parents=True, exist_ok=True)
    secrets = [api, own]
    if branch == "file":
        secrets.append(sidecar.load_or_create_key(str(key_file))[0])
    elif branch == "file_without_key":
        key_file.write_text("", encoding="utf-8")
    code, out, err = _inspect(capsys, _project(tmp_path, BLOCKED_DEFAULT))
    folder = tmp_path / "report"
    texts = {"stdout": out, "stderr": err, "json": (folder / "report.json").read_text(encoding="utf-8"),
             "html": (folder / "report.html").read_text(encoding="utf-8")}
    assert code == 0
    for secret in secrets:
        for where, text in texts.items():
            assert secret not in text, f"{branch}: a key reached the {where}"


# ── 6 · doctor's commitment-key logic, one copy (A1.8) ────────────────────────────────────────────────────────

def _cfg(tmp_path, **kw) -> FoxyConfig:
    return FoxyConfig(spool_path=str(tmp_path / "s" / "spool.sqlite3"), **kw)


def test_the_key_source_names_where_never_what(tmp_path):
    secret = "a-key-nobody-may-print-0123456789abcdef"
    path = sidecar.default_key_path(str(tmp_path / "s" / "spool.sqlite3"))
    assert sidecar.commitment_key_source(_cfg(tmp_path, api_key=secret, commitment_key=secret)) == ("api_key", None)
    assert sidecar.commitment_key_source(_cfg(tmp_path, api_key="k", commitment_key=secret)) == ("setting", None)
    assert sidecar.commitment_key_source(_cfg(tmp_path, api_key="k")) == ("to_make", path)
    pathlib.Path(path).parent.mkdir(parents=True)
    pathlib.Path(path).write_text("", encoding="utf-8")
    assert sidecar.commitment_key_source(_cfg(tmp_path, api_key="k")) == ("file_without_key", path)
    pathlib.Path(path).unlink()
    key, _ = sidecar.load_or_create_key(path)
    result = sidecar.commitment_key_source(_cfg(tmp_path, api_key="k"))
    assert result == ("file", path) and key not in repr(result)


def test_doctors_key_lines_are_byte_for_byte_what_they_were(tmp_path, capsys):
    """Green at 6245dd0e by design: it holds the five lines `foxy doctor` printed before its logic moved into
    `sidecar.commitment_key_source`, word for word."""
    a = cli._ARROW
    path = sidecar.default_key_path(str(tmp_path / "s" / "spool.sqlite3"))
    cases = [
        (dict(api_key="k1", commitment_key="k1"),
         f"  {a} Commitment key: your API key, which Foxy Audit receives with every request. Unset "
         f"FOXY_COMMITMENT_KEY to use the key file the SDK keeps, or set a key Foxy Audit never sees.\n"),
        (dict(api_key="k1", commitment_key="k2"),
         f"  {a} Commitment key: FOXY_COMMITMENT_KEY, a key Foxy Audit never sees.\n"),
        (dict(api_key="k1"),
         f"  {a} Commitment key: none yet. Your program makes one at {path} when it starts with your "
         f"API key. Back that file up.\n"),
    ]
    for kw, want in cases:
        cli._commitment_key_notice(_cfg(tmp_path, **kw))
        assert capsys.readouterr().out == want
    pathlib.Path(path).parent.mkdir(parents=True)
    pathlib.Path(path).write_text("", encoding="utf-8")
    cli._commitment_key_notice(_cfg(tmp_path, api_key="k1"))
    assert capsys.readouterr().out == (
        f"  {a} Commitment key: {path} holds no key, so your program uses your API key, which Foxy Audit "
        f"receives. Move that file aside, or set FOXY_COMMITMENT_KEY.\n")
    pathlib.Path(path).unlink()
    sidecar.load_or_create_key(path)
    cli._commitment_key_notice(_cfg(tmp_path, api_key="k1"))
    assert capsys.readouterr().out == (
        f"  {a} Commitment key: the key file at {path}. Back it up: without it you cannot prove which "
        f"text a commitment came from.\n")


def test_stats_names_the_fullest_pair(tmp_path):
    sp = spool.EventSpool(str(tmp_path / "s.sqlite3"), max_rows=10)
    for i in range(3):
        sp.enqueue("https://x/v1/logs/batch", "k1", {"event_id": f"a{i}", "client_id": "c"})
    sp.enqueue("https://x/v1/logs/batch", "k2", {"event_id": "b0", "client_id": "c"})
    refs = (spool.key_ref("https://x/v1/logs/batch", "k1"), spool.key_ref("https://x/v1/logs/batch", "k2"))
    assert sp.stats(configured=refs)["fullest"] == 3, "the largest pair, not the total of 4"
