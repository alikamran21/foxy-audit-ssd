"""#177 / #176 · the offline demo cannot be made to transmit, and says which SDK it runs.

`demo/mock_llm.py --scenario all` is a merge gate whose claim is that nothing
leaves the machine. Two ways that claim was once falsifiable from outside the
command are pinned here: a FOXY_API_KEY in the environment (api_key="" is
load-bearing -- an empty string is never resolved from the env, None is), and
the shared durable spool (~/.foxy-audit), which a --live run used to leave
rows in for the next client to flush. Both were closed at c6c95bc; this is the
contract, driven rather than read: the module is imported with the key set and
the offline client must still be disabled with no dispatcher behind it.
"""
from __future__ import annotations

import importlib
import os
import pathlib
import re
import sys
import threading

import pytest

_DEMO = pathlib.Path(__file__).resolve().parent
_REPO = _DEMO.parent


def _fresh_mock_llm(monkeypatch):
    monkeypatch.setenv("FOXY_API_KEY", "foxy_sk_not_a_real_key_but_set")
    for name in ("FOXY_BACKEND_URL", "FOXY_ENDPOINT"):         # the demo reads both (#597): a dead port either way
        monkeypatch.setenv(name, "http://127.0.0.1:1")
    for name in ("mock_llm", "demo.mock_llm"):
        sys.modules.pop(name, None)
    monkeypatch.syspath_prepend(str(_DEMO))
    return importlib.import_module("mock_llm")


def test_the_offline_client_ignores_a_key_in_the_environment(monkeypatch):
    before = {t.name for t in threading.enumerate()}
    mod = _fresh_mock_llm(monkeypatch)
    assert mod.foxy.cfg.enabled is False, "a FOXY_API_KEY in the env armed the offline demo"
    assert not (set(t.name for t in threading.enumerate()) - before), "the offline client started a dispatcher"
    assert not mod._LIVE, "the module believes it is live with no --live flag"


def test_live_keeps_its_own_spool_and_it_is_gitignored():
    """A --live run's leftovers must never sit where the next offline client
    would flush them. The spool path is the demo's own, beside this file, and
    the repo never commits it."""
    src = (_DEMO / "mock_llm.py").read_text(encoding="utf-8")
    fn = src[src.index("def enable_live("):src.index("_LIVE[\"endpoint\"] = ")]
    assert '".demo-spool.sqlite3"' in fn and "spool_path=spool" in fn, fn
    assert "os.path.dirname(os.path.abspath(__file__))" in fn, "the live spool is not anchored beside the demo"
    ignore = (_REPO / ".gitignore").read_text(encoding="utf-8")
    assert re.search(r"^demo/\.demo-spool\.sqlite3\*?$", ignore, re.M), "the live spool is not gitignored"
    assert re.search(r"^demo/commitment\.key$", ignore, re.M), "the key the SDK writes beside that spool is not gitignored"


def test_the_banner_names_the_imported_sdk_and_shouts_when_it_is_behind(monkeypatch, capsys, tmp_path):
    """#176 · the demo once ran foxy_audit 1.2.0 out of backend/.venv and said
    nothing. The banner prints the imported version and its path, and warns
    when the repo's VERSION is ahead of it -- driven with a VERSION the
    installed SDK cannot match. L27 · #614 · that VERSION is the test's own: the
    demo reads `<its folder>/../VERSION`, so its `__file__` is pointed into a
    folder whose VERSION says 99.0.0. Writing the real one and back left it CRLF
    on Windows (test_l27_version_untouched.py)."""
    mod = _fresh_mock_llm(monkeypatch)
    import foxy_audit
    mod._report_sdk_version()
    out = capsys.readouterr().out
    assert foxy_audit.__version__ in out and os.path.dirname(foxy_audit.__file__) in out
    (tmp_path / "demo").mkdir()
    (tmp_path / "VERSION").write_text("99.0.0\n", encoding="utf-8")
    monkeypatch.setattr(mod, "__file__", str(tmp_path / "demo" / "mock_llm.py"))
    mod._report_sdk_version()
    out = capsys.readouterr().out
    assert "OLDER SDK" in out and "pip install -e ./sdk" in out, out
