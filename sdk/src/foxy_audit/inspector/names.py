"""The names the scan (``inputs``) and the watch (``runtime``) both read, one rule each and never a copy (L84;
foxy-extras plans/features-2027/f7-answer-safety.md, Amendment 51.6).

``secret_name`` and its word lists say whether a setting's name is a secret's (L81 to L83); ``_CONNECTION`` is a
connection string with a password; ``_TOOL_ROLES``, ``_TOOL_TYPES`` and ``_ASSISTANT_ROLES`` name a tool's result
and the AI's own turn in a conversation. Moved here from ``inputs`` byte for byte, so the runtime reads them
without importing the scan (S6: 38 ms and 1 MB against 1.6 ms and 12 KB on Windows 3.13). ``inputs`` imports
each back under its own name.
"""
from __future__ import annotations

import re

_TOOL_ROLES = frozenset({"tool", "function"})
_TOOL_TYPES = frozenset({"tool_result", "function_call_output"})
_ASSISTANT_ROLES = frozenset({"assistant", "model", "ai"})
#: N2 (d): a connection string with a password; bounded, so it runs in linear time on any text.
_CONNECTION = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,31}://[^/\s:@]{1,256}:[^/\s@]{1,256}@")

#: N2 (a): the word parts that say a secret, the endings a part glued to another may have (Q9), and MAIN's cut
#: (Amendment 33.1): a name whose last part, first part or any part says it is not the secret itself.
_WORDS = frozenset({"KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PWD", "CREDENTIAL", "AUTH", "PRIVATE", "CERT",
                    "DSN", "CONNECTION", "WEBHOOK", "SIGNING", "SALT", "COOKIE", "SESSION"})
_ENDINGS = ("PASSWORD", "PASSWD", "SECRET", "TOKEN")
#: F7 Amendment 35, N6: also a last part PATH, FILE, NAME, TIMEOUT, LIMIT or PREFIX, or URL unless the name reads
#: DATABASE then URL (L82, F1: or holds WEBHOOK, rework 1, T6: or WEBHOOKS, before any count); and the exact name PWD
#: (the working folder).
_NOT_LAST = frozenset({"ID", "PORT", "ARN", "AT", "EXPIRES", "ENABLED", "PATH", "FILE", "NAME", "TIMEOUT", "LIMIT",
                       "PREFIX"})
_NOT_FIRST = frozenset({"ALLOW", "ENABLE", "DISABLE", "USE"})
#: L82, F1 (#788): a word part after one of these says no secret (``MAX_TOKENS`` is a count); rework 1, T5: every part
#: after one, not only the next, and a last part that is one cuts the name.
_COUNTS = frozenset({"MAX", "MIN", "NUM", "COUNT", "TOTAL"})
#: L82, F1 and rework 1, T6: the parts that lift the URL cut, a webhook's, read as the word rule reads a plural.
_HOOKS = frozenset({"WEBHOOK", "WEBHOOKS"})
_PARTS = re.compile(r"[_\-.\s]+|(?<=[a-z0-9])(?=[A-Z])")


def _says(part: str) -> bool:
    """A word part that says a secret, or (N6) its plural."""
    return any(p in _WORDS or p.endswith(_ENDINGS) for p in ((part, part[:-1]) if part.endswith("S") else (part,)))


def secret_name(name: str) -> bool:
    """Does a setting's name say it is a secret (N2 (a), Q9, MAIN's cut and N6)? Its word parts, split at ``_``,
    ``-``, ``.``, a space and a lower-case letter or digit before a capital, in any case. L82, F1 and rework 1, T5: no
    part after MAX, MIN, NUM, COUNT or TOTAL says anything, and a last part that is one cuts the name; a part WEBHOOK
    (T6: or WEBHOOKS) before any count lifts the URL cut (a webhook's URL is a secret), and the other last-part cuts
    still apply (F7 Amendment 38: ``WEBHOOK_PORT`` is not one)."""
    parts = [p.upper() for p in _PARTS.split(name) if p]
    if (not parts or name == "PWD" or parts[-1] in _NOT_LAST or parts[-1] in _COUNTS or parts[0] in _NOT_FIRST
            or "PUBLIC" in parts):
        return False
    saying = parts[:next((i for i, p in enumerate(parts) if p in _COUNTS), len(parts))]
    database_url = any(a == "DATABASE" and b == "URL" for a, b in zip(parts, parts[1:]))
    if parts[-1] == "URL" and not (database_url or _HOOKS & set(saying)):
        return False
    return database_url or any(_says(p) for p in saying)


def says_by_its_last_word(name: str) -> bool:
    """The watch's (L84 rework 2, F7 Amendment 56, H4): a name ``secret_name`` reads as a secret's whose value is held
    whatever its shape: its last part says a secret (plural included; no count before it), or it reads DATABASE then
    URL, or it is a webhook's URL. Any other secret's name mentions one only before its last word (``COOKIE_DOMAIN``,
    ``AUTH_REGION``), and the watch holds its value only when it looks like a key. ``secret_name`` is unchanged."""
    if not secret_name(name):
        return False
    parts = [p.upper() for p in _PARTS.split(name) if p]
    if any(a == "DATABASE" and b == "URL" for a, b in zip(parts, parts[1:])):
        return True
    saying = parts[:next((i for i, p in enumerate(parts) if p in _COUNTS), len(parts))]
    if parts[-1] == "URL":
        return bool(_HOOKS & set(saying))
    return len(saying) == len(parts) and _says(parts[-1])
