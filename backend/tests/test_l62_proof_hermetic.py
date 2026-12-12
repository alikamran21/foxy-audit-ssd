"""L62 · the last checks' parts that need no database (f5-live-proof.md, section 8 and Amendment 10).

Check 12's lists: `judge.content_blind_keys` reads `safe_keys` out of `content_blind_meta` as `dataset/build_dataset.py`
reads it (the two reads held equal without importing `dataset/`), `JUDGE_POLICY_KEYS` is what a snapshot hands, Qwen's
prior-review answer is fixed by code, and `worker._unlisted_handed` flags a field outside any list. Check 15 judged
against a faked fetch: each rule, the certificate's days, an unverified certificate, an unreachable page, a page that
is not https, the result's order, and no header's value in the evidence.

Rework 1 (Amendment 11): a page that answers other than 2xx is `not_run` with its status, so a 404 that carries the
headers cannot pass (6); the receipt kinds are one list in migration 0099, `usage.RECEIPT_KINDS` and the Proof page,
with the AI judge counts among them (8).

Rework 2 (Amendment 12, 2): `proof.NO_CALL_REASONS`, the stored reasons that mean no judge was called, is exactly the
labels the code can store on that path, read from the source.

L63 rework 2 (Amendment 16, 2): check 15's frame protection counts a CSP `frame-ancestors` only when it names no
wildcard source, and the two pages production checks still meet it.
"""

from __future__ import annotations

import ast
import pathlib
import re
import ssl
import time
from datetime import datetime, timezone

import pytest

from app import judge, proof, qwen_judge
from app import worker as workermod
from app.config import get_settings
from app.policy_snapshot import JUDGE_POLICY_KEYS, POLICY_SNAPSHOT_SCHEMA, judge_policy_config

REPO = pathlib.Path(__file__).resolve().parents[2]


# ── check 12's lists ─────────────────────────────────────────────────────────────────────────────────────────────

def test_content_blind_keys_reads_what_build_dataset_reads():
    """`build_dataset._allowlist_from`, compiled from its source alone, reads the same tuple."""
    source = (REPO / "dataset" / "build_dataset.py").read_text(encoding="utf-8")
    fn = next(n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name == "_allowlist_from")
    space: dict = {"LabelDisagreement": RuntimeError}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), "build_dataset._allowlist_from", "exec"), space)
    assert tuple(space["_allowlist_from"](judge.content_blind_meta)) == judge.content_blind_keys()
    assert "policy_tag" in judge.content_blind_keys()


def test_judge_policy_keys_are_what_a_snapshot_hands():
    snapshot = {"schema": POLICY_SNAPSHOT_SCHEMA, "pii_detection": True, "prompt_injection": True,
                "regulated_data_mode": False, "max_token_threshold": 1000, "confidence_threshold": "strict",
                "notify_on_breach": True}
    assert tuple(judge_policy_config(snapshot)) == JUDGE_POLICY_KEYS


def test_qwens_prior_review_answer_is_fixed_by_code():
    """Out of the worker's boundary (built inside `qwen_judge` during the call), so held here: counts and the tag."""
    assert qwen_judge._PRIOR_REVIEW_COUNTS == ("escalations", "cleared", "confirmed_breach", "policy_gap",
                                               "window_days")
    answer = qwen_judge._prior_reviews_payload(lambda: {"escalations": 2, "note": "a reviewer's words",
                                                        "cleared": 1}, "chat")
    assert set(answer) == set(qwen_judge._PRIOR_REVIEW_COUNTS) | {"untrusted_metadata"}, answer
    assert answer["untrusted_metadata"] == {"policy_tag": "chat"}


def _listed():
    meta = judge.content_blind_meta({"token_count": 3, "policy_tag": "chat", "pii_signals": [], "event_type": "x",
                                     "commitment_alg": "hmac", "prompt_hash": "a" * 64,
                                     "event_metadata": {"provider": "openai", "model": "m", "egress_checked": "c"}})
    history = dict.fromkeys(workermod.HISTORY_KEYS, 0)
    policy = dict.fromkeys(JUDGE_POLICY_KEYS, True)
    return meta, history, policy


def test_a_projected_payload_with_listed_fields_only_is_not_unlisted():
    assert workermod._unlisted_handed(*_listed()) is False
    meta, _h, _p = _listed()
    assert workermod._unlisted_handed(meta, None, None) is False


@pytest.mark.parametrize("where", ["top", "event_metadata", "history", "policy", "event_metadata_shape"])
def test_a_field_outside_any_list_is_unlisted(where):
    meta, history, policy = _listed()
    if where == "top":
        meta = dict(meta, prompt_text_length=12)
    elif where == "event_metadata":
        meta = dict(meta, event_metadata=dict(meta["event_metadata"], system_prompt_id="s"))
    elif where == "history":
        history = dict(history, recent_topics=2)
    elif where == "policy":
        policy = dict(policy, customer_notes=True)
    else:
        meta = dict(meta, event_metadata="not a mapping")
    assert workermod._unlisted_handed(meta, history, policy) is True


# ── check 15, against a faked fetch ──────────────────────────────────────────────────────────────────────────────

GOOD = [("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
        ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
        ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "strict-origin-when-cross-origin")]
NOW = datetime(2026, 11, 13, 12, 0, tzinfo=timezone.utc)


def _not_after(days: float) -> str:
    return time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(NOW.timestamp() + days * 86400))


def _run(monkeypatch, urls, answers):
    def fetch(url, timeout):
        assert timeout == proof.SITE_TIMEOUT_SECONDS
        a = answers[url]
        if isinstance(a, BaseException):
            raise a
        return a
    monkeypatch.setattr(proof, "_fetch", fetch)
    settings = get_settings().model_copy(update={"site_check_urls": urls})
    return proof.check_site_security(None, settings, NOW)


def test_no_urls_is_not_configured(monkeypatch):
    out = _run(monkeypatch, "", {})
    assert out.result == "not_configured" and out.evidence == {"urls": [], "setting": "SITE_CHECK_URLS"}


def test_every_rule_met_and_a_long_certificate_passes(monkeypatch):
    out = _run(monkeypatch, "https://a.example/login, https://b.example/",
               {"https://a.example/login": (200, GOOD, _not_after(58)),
                "https://b.example/": (204, GOOD[:2] + [("x-frame-options", "DENY")] + GOOD[2:], _not_after(20))})
    assert out.result == "pass", out
    assert out.evidence["urls"] == [
        {"host": "a.example", "path": "/login", "result": "pass", "status": 200, "days_left": 58, "missing": []},
        {"host": "b.example", "path": "/", "result": "pass", "status": 204, "days_left": 20, "missing": []}]


@pytest.mark.parametrize("status", [404, 500, 503, 301, 302])
def test_a_page_that_answers_other_than_2xx_is_not_run_with_its_status(monkeypatch, status):
    """Rework 1, 6: nginx's `always` headers ride on a 404 or a 5xx too, so such an answer says nothing of the page."""
    out = _run(monkeypatch, "https://a.example/", {"https://a.example/": (status, GOOD, _not_after(58))})
    assert out.result == "not_run", out
    assert out.evidence["urls"] == [{"host": "a.example", "path": "/", "result": "not_run", "error": "status",
                                     "status": status}], out
    ok = _run(monkeypatch, "https://a.example/", {"https://a.example/": (200, GOOD, _not_after(58))})
    assert ok.result == "pass", ok


@pytest.mark.parametrize("drop,missing", [
    ("Strict-Transport-Security", ["hsts"]), ("Content-Security-Policy", ["content_security_policy",
                                                                          "frame_protection"]),
    ("X-Content-Type-Options", ["nosniff"]), ("Referrer-Policy", ["referrer_policy"])])
def test_a_missing_rule_fails_and_is_named(monkeypatch, drop, missing):
    headers = [h for h in GOOD if h[0] != drop]
    out = _run(monkeypatch, "https://a.example/", {"https://a.example/": (200, headers, _not_after(58))})
    assert out.result == "fail" and out.evidence["urls"][0]["missing"] == missing, out


def test_a_short_hsts_and_x_frame_options_alone(monkeypatch):
    headers = [("Strict-Transport-Security", "max-age=86400"), ("Content-Security-Policy", "default-src 'self'"),
               ("X-Frame-Options", "SAMEORIGIN"), ("X-Content-Type-Options", "nosniff"),
               ("Referrer-Policy", "no-referrer")]
    out = _run(monkeypatch, "https://a.example/", {"https://a.example/": (200, headers, _not_after(58))})
    assert out.evidence["urls"][0]["missing"] == ["hsts"], out


@pytest.mark.parametrize("sources,met", [
    ("*", False), ("https:", False), ("https://*.example.com", False),
    ("'none'", True), ("'self'", True), ("'self' https://app.foxyaudit.tech", True)])
def test_frame_ancestors_counts_only_with_no_wildcard_source(monkeypatch, sources, met):
    """L63 rework 2, 2 (Amendment 16): any policy holding the text `frame-ancestors` met frame protection, so a page
    that any site can frame (`frame-ancestors *`, no `X-Frame-Options`) was called served securely. The directive now
    counts only when it names no `*`, no bare scheme and no host with `*`."""
    headers = [h for h in GOOD if h[0] != "Content-Security-Policy"]
    headers.append(("Content-Security-Policy", f"default-src 'none'; frame-ancestors {sources}"))
    out = _run(monkeypatch, "https://a.example/", {"https://a.example/": (200, headers, _not_after(58))})
    assert out.evidence["urls"][0]["missing"] == ([] if met else ["frame_protection"]), out


def test_the_pages_production_checks_keep_their_frame_protection():
    """Amendment 16, 2: what each page of `SITE_CHECK_URLS` serves still counts. checkout.'s policy is nginx's own
    header (a `frame-src` with a wildcard host, then `frame-ancestors 'none'`); app.'s /login answers with the
    backend's (`page_csp.BASE_POLICY`, the tail of every page policy), read here without its `X-Frame-Options` DENY."""
    from app.page_csp import BASE_POLICY
    conf = (REPO / "deploy" / "nginx-foxyaudit.conf").read_text(encoding="utf-8")
    block = conf.split("server_name checkout.foxyaudit.tech;", 1)[1].split("\nserver {", 1)[0]
    csp = re.findall(r'add_header Content-Security-Policy "([^"]+)" always;', block)
    assert len(csp) == 1 and "frame-src https://*." in csp[0], csp
    for policy in (csp[0], BASE_POLICY):
        assert "frame_protection" not in proof.missing_site_rules([("Content-Security-Policy", policy)]), policy


def test_a_certificate_with_fewer_than_14_days_fails(monkeypatch):
    out = _run(monkeypatch, "https://a.example/", {"https://a.example/": (200, GOOD, _not_after(13.5))})
    assert out.result == "fail" and out.evidence["urls"][0]["days_left"] == 13, out


def test_a_certificate_that_does_not_verify_fails_with_the_type_only(monkeypatch):
    err = ssl.SSLCertVerificationError(1, "certificate verify failed: self-signed certificate (_ssl.c:1000)")
    out = _run(monkeypatch, "https://a.example/", {"https://a.example/": err})
    assert out.result == "fail" and out.evidence["urls"][0] == {"host": "a.example", "path": "/", "result": "fail",
                                                                "error": "SSLCertVerificationError"}, out


def test_an_unreachable_page_is_not_run_unless_another_fails(monkeypatch):
    out = _run(monkeypatch, "https://a.example/", {"https://a.example/": ConnectionRefusedError(111, "refused")})
    assert out.result == "not_run" and out.evidence["urls"][0]["error"] == "ConnectionRefusedError", out
    out = _run(monkeypatch, "https://a.example/,https://b.example/",
               {"https://a.example/": TimeoutError("timed out"), "https://b.example/": (200, GOOD[1:], _not_after(58))})
    assert out.result == "fail", out


def test_a_url_that_is_not_https_fails(monkeypatch):
    out = _run(monkeypatch, "http://a.example/", {})
    assert out.result == "fail" and out.evidence["urls"][0]["error"] == "not_https", out


def test_the_evidence_holds_no_header_value(monkeypatch):
    out = _run(monkeypatch, "https://a.example/", {"https://a.example/": (200, GOOD[1:], _not_after(58))})
    blob = proof.canonical_json(out.evidence)
    for _name, value in GOOD:
        if value not in proof.SITE_RULES:                 # `nosniff` is both a value and the rule's own name
            assert value not in blob, value
    assert "63072000" not in blob and "frame-ancestors" not in blob


# ── the plain words ──────────────────────────────────────────────────────────────────────────────────────────────

def test_the_three_promises_in_plain_words():
    assert proof.PLAIN["judge_payload"] == "The AI judge was given only the allowed fields"
    assert proof.PLAIN["deletion"] == "Nothing of this workspace is kept past its time"
    assert proof.PLAIN["site_security"] == "The sites where you sign in and pay are served securely"


# ── Rework 1, 8 · one list of receipt kinds ──────────────────────────────────────────────────────────────────────

def test_the_receipt_kinds_are_one_list_in_the_migration_the_purges_and_the_page():
    from app import usage
    tree = ast.parse((REPO / "backend" / "migrations" / "versions" / "0099_proof_last_checks.py")
                     .read_text(encoding="utf-8"))
    kinds = next(ast.literal_eval(n.value) for n in tree.body
                 if isinstance(n, ast.Assign) and [getattr(t, "id", None) for t in n.targets] == ["KINDS"])
    assert tuple(kinds) == usage.RECEIPT_KINDS
    assert "judge_payload_counts" in usage.RECEIPT_KINDS
    page = (REPO / "foxy-dashboard" / "foxy-audit-premium.html").read_text(encoding="utf-8")
    words = page[page.index("var KIND_WORDS={"):]
    words = words[:words.index("};")]
    for kind in usage.RECEIPT_KINDS:
        assert f"{kind}:'" in words, f"the Proof page has no words for receipts of {kind}"
    assert "judge_payload_counts:'AI judge counts'" in words


# ── Rework 2, 2 · the reasons that mean no judge was called ──────────────────────────────────────────────────────

_JUDGE_MODULES = ("judge_routing.py", "gemini.py", "openai_judge.py", "qwen_judge.py", "worker.py")


def _no_call_labels() -> tuple[set, list]:
    """Every reason the code can store when no judge was called, read from the source: `judge_routing`'s problems,
    a literal (or a literal default) handed to a provider's `_fallback`, and an f-string's leading literal (a prefix,
    kept with its ":"). Also each `_fallback` argument of any other shape, which this read cannot classify."""
    labels, unread = set(), []
    for name in _JUDGE_MODULES:
        tree = ast.parse((REPO / "backend" / "app" / name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (isinstance(node, ast.Assign) and len(node.targets) == 1
                    and isinstance(node.targets[0], ast.Subscript)
                    and getattr(node.targets[0].value, "id", None) == "problems"
                    and isinstance(node.value, ast.Constant)):
                labels.add(node.value.value)
            if not (isinstance(node, ast.Call) and node.args
                    and (getattr(node.func, "id", None) == "_fallback"
                         or getattr(node.func, "attr", None) == "_fallback")):
                continue
            arg = node.args[0]
            if isinstance(arg, ast.Constant):
                labels.add(arg.value)
            elif isinstance(arg, ast.JoinedStr) and isinstance(arg.values[0], ast.Constant):
                labels.add(arg.values[0].value)
            elif (isinstance(arg, ast.Call) and getattr(arg.func, "attr", None) == "get"
                  and getattr(arg.func.value, "attr", None) == "problems"):
                labels.update(a.value for a in arg.args[1:] if isinstance(a, ast.Constant))
            elif not (isinstance(arg, ast.Attribute) and arg.attr == "__name__"):     # type(exc).__name__: a call failed
                unread.append(f"{name}:{node.lineno}")
    return labels, unread


def test_the_no_call_reasons_are_every_label_the_code_stores_when_no_judge_was_called():
    """`proof.NO_CALL_REASONS`, which `_GRADED_BEFORE_COUNT_SQL` reads, is exactly the labels the code stores when no
    judge could be called. Every other stored reason is an exception's type name: a call was made and failed."""
    labels, unread = _no_call_labels()
    assert unread == [], f"a _fallback reason of a shape this guard cannot classify: {unread}"
    assert set(proof.NO_CALL_REASONS) == labels, (set(proof.NO_CALL_REASONS) ^ labels)
    assert len(proof.NO_CALL_REASONS) == len(set(proof.NO_CALL_REASONS))
    for reason in proof.NO_CALL_REASONS:
        assert reason == reason.lower(), f"{reason} could be read as an exception's type name"
