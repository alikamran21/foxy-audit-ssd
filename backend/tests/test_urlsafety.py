"""``app.urlsafety.assert_public_http_url`` — the one destination check (#367).

Hermetic: resolution is pinned through ``urlsafety._resolve`` so no test
touches a resolver. Runs in the stdlib-only CI tier (``python -m pytest tests
--ignore=tests/integration``) next to ``test_chain.py``.
"""

from __future__ import annotations

import re
import socket

import pytest

from app import urlsafety
from app.urlsafety import assert_public_http_url

PUBLIC = "93.184.216.34"          # a globally routable v4 — what a real receiver looks like


@pytest.fixture
def resolves_to(monkeypatch):
    """Pin what every hostname resolves to for one test."""
    def _pin(*addrs):
        monkeypatch.setattr(urlsafety, "_resolve", lambda host: list(addrs))
    return _pin


# ── refused: the plan's table, plus the ranges a reader would ask about ─────

@pytest.mark.parametrize("url,reason", [
    ("http://127.0.0.1", "must be an https URL"),
    ("https://10.0.0.1", "private or internal address (10.0.0.1)"),
    ("https://[::1]", "private or internal address (::1)"),
    ("https://[::ffff:10.0.0.1]", "private or internal address (::ffff:10.0.0.1)"),
    ("https://169.254.169.254", "private or internal address (169.254.169.254)"),
    ("https://metadata.google.internal", "local or internal hostname"),
    ("https://localhost", "local or internal hostname"),
    ("https://user:pw@example.com", "username or password"),
    ("https://example.com:5432", "default port for its scheme"),
])
def test_the_plan_table_is_refused_with_the_stated_reason(url, reason, resolves_to):
    resolves_to(PUBLIC)              # so only the rule under test can refuse
    with pytest.raises(ValueError, match=re.escape(reason)):
        assert_public_http_url(url)


@pytest.mark.parametrize("literal", [
    "127.0.0.1", "127.255.255.254", "10.255.0.1", "172.16.0.1", "172.31.255.255",
    "192.168.1.1", "169.254.1.1", "100.64.0.1",            # CGNAT
    "0.0.0.0", "224.0.0.1", "240.0.0.1", "255.255.255.255",
    "192.0.2.1", "198.51.100.1", "203.0.113.1",             # documentation ranges
    "[::]", "[fe80::1]", "[fc00::1]", "[fd12:3456::1]", "[ff02::1]",
    "[2001:db8::1]",                                        # documentation v6
    "[::ffff:127.0.0.1]", "[::ffff:169.254.169.254]",       # v4-mapped
    "[2002:0a00:0001::]",                                   # 6to4 of 10.0.0.1
    "[64:ff9b::a00:1]",                                     # NAT64 of 10.0.0.1
    "[2001:0:1:2:3:4:f5ff:fffe]",                           # Teredo, client 10.0.0.1
])
def test_every_non_routable_literal_is_refused(literal):
    with pytest.raises(ValueError, match="private or internal address"):
        assert_public_http_url(f"https://{literal}/hook")


def test_a_literal_never_needs_resolution(monkeypatch):
    def _no(_host):
        raise AssertionError("a literal must be judged without a lookup")
    monkeypatch.setattr(urlsafety, "_resolve", _no)
    assert assert_public_http_url("https://93.184.216.34/x").hostname == "93.184.216.34"
    with pytest.raises(ValueError):
        assert_public_http_url("https://10.0.0.1/x")


@pytest.mark.parametrize("host", [
    "localhost", "foo.localhost", "db.internal", "metadata.google.internal",
    "foxy-db", "worker",                                    # compose service names
])
def test_names_that_can_never_be_public_are_refused_before_any_lookup(host, monkeypatch):
    def _no(_host):
        raise AssertionError(f"{host!r} must be refused by name, not resolved")
    monkeypatch.setattr(urlsafety, "_resolve", _no)
    with pytest.raises(ValueError, match="local or internal hostname"):
        assert_public_http_url(f"https://{host}/")


# ── resolution: every address counts, and the DNS-rebinding case ────────────

def test_a_hostname_resolving_to_a_private_address_is_refused(resolves_to):
    resolves_to("10.0.0.5")
    with pytest.raises(ValueError, match="resolves to a private or internal address \\(10.0.0.5\\)"):
        assert_public_http_url("https://hooks.example.com/x")


def test_one_private_answer_among_public_ones_is_enough_to_refuse(resolves_to):
    """The rebinding shape: a public A record and a private one on the same
    name. Which one the HTTP client picks is not ours to bet on."""
    resolves_to(PUBLIC, "2606:4700::1111", "192.168.0.9")
    with pytest.raises(ValueError, match="192.168.0.9"):
        assert_public_http_url("https://hooks.example.com/x")


def test_a_v6_answer_carrying_a_private_v4_is_refused(resolves_to):
    resolves_to("::ffff:10.0.0.5")
    with pytest.raises(ValueError, match="private or internal address"):
        assert_public_http_url("https://hooks.example.com/x")


def test_a_zone_id_on_a_v6_answer_does_not_hide_it(resolves_to):
    resolves_to("fe80::1%eth0")
    with pytest.raises(ValueError, match="fe80::1"):
        assert_public_http_url("https://hooks.example.com/x")


@pytest.mark.parametrize("failure", [
    lambda host: (_ for _ in ()).throw(socket.gaierror(-2, "Name or service not known")),
    lambda host: [],
    lambda host: (_ for _ in ()).throw(UnicodeError("label too long")),
])
def test_a_name_that_does_not_resolve_is_refused(failure, monkeypatch):
    monkeypatch.setattr(urlsafety, "_resolve", failure)
    with pytest.raises(ValueError, match="does not resolve"):
        assert_public_http_url("https://hooks.example.com/x")


# ── accepted ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("url", [
    "https://hooks.example.com/x",
    "https://hooks.example.com:443/x?y=1",
    "https://hooks.example.com./x",                          # trailing dot normalised
    "  https://hooks.example.com/x  ",
])
def test_a_public_https_url_is_returned_parsed(url, resolves_to):
    resolves_to(PUBLIC, "2606:4700::1111")
    parts = assert_public_http_url(url)
    assert parts.scheme == "https" and parts.hostname.rstrip(".") == "hooks.example.com"


def test_a_public_literal_is_accepted():
    assert assert_public_http_url("https://[2606:4700::1111]/x").hostname == "2606:4700::1111"
    assert assert_public_http_url("https://[::ffff:8.8.8.8]/x").hostname == "::ffff:8.8.8.8"


# ── the scheme switch, and the messages a 422 carries ───────────────────────

def test_http_is_refused_unless_the_caller_opts_in(resolves_to):
    resolves_to(PUBLIC)
    with pytest.raises(ValueError, match="must be an https URL"):
        assert_public_http_url("http://hooks.example.com/x")
    assert assert_public_http_url("http://hooks.example.com/x", https_only=False).scheme == "http"
    with pytest.raises(ValueError, match="default port"):
        assert_public_http_url("http://hooks.example.com:443/x", https_only=False)
    with pytest.raises(ValueError, match="must be an http\\(s\\) URL"):
        assert_public_http_url("ftp://hooks.example.com/x", https_only=False)


@pytest.mark.parametrize("url,reason", [
    ("", "must be an https URL"),
    (None, "must be a URL"),
    (42, "must be a URL"),                                   # a discovery doc can say anything
    ("https://", "has no hostname"),
    ("https://example.com:abc/", "has an invalid port"),
    ("https://@example.com/", "username or password"),
])
def test_malformed_urls_are_refused_not_crashed(url, reason):
    with pytest.raises(ValueError, match=reason):
        assert_public_http_url(url)


def test_the_reason_never_repeats_the_url(resolves_to):
    """A 422 detail and a warning line both carry this text; the path and
    query are the customer's, and neither needs them."""
    resolves_to("10.0.0.5")
    with pytest.raises(ValueError) as e:
        assert_public_http_url("https://hooks.example.com/secret-path?token=abc")
    assert "secret-path" not in str(e.value) and "token=abc" not in str(e.value)
