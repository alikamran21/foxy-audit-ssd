"""L56 (1.21.0) · the egress check: a record that may hold the customer's text is stopped, never sent.

Before a record is spooled, :func:`check` compares its whole outgoing form (every string the wire body carries but
the six the SDK computes, :data:`SDK_OWN`) with the texts the SDK still holds for it: every string of the prompt in
any shape, the response as :func:`adapters.response_text` reads it, an exception record's message, and on the
decorator path the call's other string arguments except the seven ``_metadata`` copies. A match stops the record
(foxy-extras ``plans/features-2027/f5-live-proof.md``, D1 and Amendment 6, A1):

(a) a field and the text share a run of at least :data:`MIN_RUN` characters that spans two words (holds a space
    inside it) or holds a non-ASCII character; or
(b) a field and the text share a token of at least :data:`MIN_TOKEN` characters that the SDK's own regex detectors
    flag (an email, an SSN, a phone number, an IP address, a card number, a secret key), or (rework 2, R9) a value
    of that length the detectors find in the field, read whole however its spaces or brackets split it into
    tokens. Presidio is left out.

Both sides are casefolded and each run of whitespace becomes one space. Identifiers (model names, UUIDs, URLs, tool
names, rule ids) are single tokens that no detector flags, so an honest record that names its model in the system
prompt is sent. Measured on the laptop (Amendment 6): an excerpt of 24 characters or more was caught every time, 16
most of the time, 12 not at all. It is a check, measured, not a guarantee.

⚠ NOTHING HERE RETURNS, LOGS OR RAISES A TEXT OR A VALUE. :func:`check` answers with the names of the fields that
matched, which are the wire's own vocabulary.
"""

from __future__ import annotations

import dataclasses
import re
from typing import Any, Iterable

from . import adapters, pii
from .policy import _SECRET_RULES

#: The shortest shared run that stops a record by rule (a).
MIN_RUN = 16
#: The shortest shared token that stops a record by rule (b), when a detector flags it.
MIN_TOKEN = 8
#: Fields the SDK computes itself and that cannot hold text: not compared.
SDK_OWN = frozenset({"event_id", "prompt_hash", "response_hash", "commitment_alg", "token_count", "client_seq"})
#: What ``egress_checked`` says: texts were held and compared, or there was no text to compare.
COMPARED = "compared"
NOTHING_TO_COMPARE = "nothing_to_compare"
#: Rework 2 (R11) · rule (a) looks each distinct window up in the text, a pass at C speed each, up to this many
#: windows; past it, it reads the text once and looks each of the text's windows up among the fields' (a pass at
#: Python speed, about 800 of the others on the laptop). So its cost is bounded by a fixed multiple of one pass over
#: the text, whatever the number of fields.
LOOKUPS = 256
#: Rework 2 (R10) · how deep :func:`texts_of` walks containers and objects; deeper, a value is read as its text.
MAX_DEPTH = 32

_WS = re.compile(r"\s+")
#: A field token for rule (b): word characters and the joiners an email, a card, an SSN or a key is spelled with.
_TOKEN = re.compile(r"[\w.@+\-]+")
_NOT_DIGIT = re.compile(r"\D")


def normalise(text: str) -> str:
    """Casefolded, each run of whitespace one space, stripped."""
    return _WS.sub(" ", text.casefold()).strip()


def _leaves(value: Any, out: list) -> list:
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            _leaves(item, out)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _leaves(item, out)
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        out.append(str(value))
    return out


def _data(obj: Any) -> Any:
    """Rework 2 (R10) · an object's own data: pydantic's ``model_dump()``, a dataclass's fields, a ``dict()`` or a
    ``to_dict()``, else its text."""
    dump = getattr(obj, "model_dump", None)
    if callable(dump):
        return dump()
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return dataclasses.asdict(obj)
    for name in ("dict", "to_dict"):
        method = getattr(obj, name, None)
        if callable(method):
            return method()
    return str(obj)


def _walk(value: Any, out: list, depth: int) -> None:
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, (bytes, bytearray)):
        out.append(bytes(value).decode("utf-8", errors="replace"))
    elif isinstance(value, (int, float)):
        out.append(str(value))
    elif depth >= MAX_DEPTH:
        out.append(str(value))
    elif isinstance(value, dict):
        for item in value.values():
            _walk(item, out, depth + 1)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            _walk(item, out, depth + 1)
    else:
        try:
            data = _data(value)
        except Exception:                               # noqa: BLE001 (an object that cannot say its data)
            data = str(value)
        _walk(data, out, depth + 1)


def texts_of(value: Any) -> list[str]:
    """Every string of ``value`` in any shape. Rework 2 (R10): lists, tuples, sets and dicts are walked here, and each
    object in them is read by its own data (:func:`_data`) before its text, so a message object's line breaks and
    quotes stay what they are. The commitment does not read it this way: ``hashing`` is unchanged. Never raises; what
    cannot be read gives nothing."""
    out: list = []
    try:
        _walk(value, out, 0)
    except Exception:                                   # noqa: BLE001 (recording never disturbs the host)
        pass
    return out


def response_texts(response: Any) -> list[str]:
    """The response as the response scan reads it; an exception record's message."""
    if isinstance(response, BaseException):
        return [str(response)]
    try:
        return [adapters.response_text(response)[0]]
    except Exception:                                   # noqa: BLE001
        return []


def outgoing(payload: dict, *, compare_agent: bool = True) -> list[tuple[str, str]]:
    """(field, string) for every string the wire body carries but :data:`SDK_OWN`; ``event_metadata`` by key."""
    out = []
    for key, value in payload.items():
        if key in SDK_OWN or (key == "agent" and not compare_agent):
            continue
        if key == "event_metadata" and isinstance(value, dict):
            for meta_key, meta_value in value.items():
                out.extend((f"event_metadata.{meta_key}", s) for s in _leaves(meta_value, []))
        else:
            out.extend((key, s) for s in _leaves(value, []))
    return out


def _flagged(token: str) -> bool:
    """Does a detector of the SDK's own flag this token? Regex only (no Presidio)."""
    if (pii.EMAIL.search(token) or pii._SSN_RE.search(token) or pii._IPV4_RE.search(token)
            or pii._has_phone(token) or pii._has_card(token)):
        return True
    return any(regex.search(token) for _rule, _label, regex in _SECRET_RULES)


def _flagged_spans(value: str) -> list[str]:
    """Rework 2 (R9) · each value the SDK's regex detectors find in ``value`` (as written), gated as detection gates
    it: a phone number by its digits, a card by Luhn and outside a UUID (its number only), a secret by its rule."""
    spans = [m.group() for m in pii.EMAIL.finditer(value)]
    spans += [m.group() for regex in (pii._SSN_RE, pii._IPV4_RE) for m in regex.finditer(value)]
    spans += [m.group() for m in pii._PHONE_RE.finditer(value)
              if pii._is_phone_number(_NOT_DIGIT.sub("", m.group()))]
    uuids = pii._uuid_spans(value)
    spans += [m.group()[pii._pan_start(m.group()):] for m in pii._CARD_CANDIDATE_RE.finditer(value)
              if pii._accepts_card(m, uuids)]
    spans += [m.group() for _rule, _label, regex in _SECRET_RULES for m in regex.finditer(value)]
    return spans


def _windows(value_n: str) -> set:
    """Rule (a)'s windows of one normalised field: each run of MIN_RUN characters with a space inside it or a
    non-ASCII character."""
    if len(value_n) < MIN_RUN or (" " not in value_n and value_n.isascii()):
        return set()
    return {window for window in (value_n[j:j + MIN_RUN] for j in range(len(value_n) - MIN_RUN + 1))
            if " " in window[1:-1] or not window.isascii()}


def _shares_runs(text_n: str, fields: dict) -> set:
    """Rule (a) for every field at once (``fields``: name to normalised strings): the names that share a window with
    the text. Rework 2 (R11): every field's windows are gathered first, then looked up one by one or, past
    :data:`LOOKUPS`, matched in one pass over the text."""
    owners: dict = {}
    for name, values in fields.items():
        for value_n in values:
            for window in _windows(value_n):
                owners.setdefault(window, set()).add(name)
    hits: set = set()
    if len(owners) <= LOOKUPS:
        for window, names in owners.items():
            if not names <= hits and window in text_n:
                hits |= names
        return hits
    wanted = set().union(*owners.values())
    get = owners.get
    for i in range(len(text_n) - MIN_RUN + 1):
        names = get(text_n[i:i + MIN_RUN])
        if names:
            hits |= names
            if hits >= wanted:
                break
    return hits


def _shares_a_flagged_value(text_n: str, value: str) -> bool:
    """Rule (b): a token of at least MIN_TOKEN characters in both, flagged by a detector (read as written); or
    (rework 2, R9) a value of that length the detectors find in the field, which the text holds."""
    for token in _TOKEN.findall(value):
        token = token.strip(".-")
        if len(token) >= MIN_TOKEN and _flagged(token) and normalise(token) in text_n:
            return True
    for span in _flagged_spans(value):
        span_n = normalise(span)
        if len(span_n) >= MIN_TOKEN and span_n in text_n:
            return True
    return False


def check(texts: Iterable[str], payload: dict, *, compare_agent: bool = True) -> tuple[str, list[str]]:
    """(``egress_checked``'s value, the fields that share text with ``texts``, sorted). An empty list sends the
    record; anything else stops it. ``compare_agent=False`` on the decorator path (Amendment 6, A2)."""
    # L56 rework 1 (R6) · each text once: the decorator holds the prompt twice (as the prompt and as an argument).
    held = list(dict.fromkeys(normalise(t) for t in texts if isinstance(t, str) and t.strip()))
    if not held:
        return NOTHING_TO_COMPARE, []
    text_n = "\x00".join(held)
    fields: dict = {}
    for field, value in outgoing(payload, compare_agent=compare_agent):
        fields.setdefault(field, []).append(value)
    hits = _shares_runs(text_n, {name: [normalise(v) for v in values] for name, values in fields.items()})
    for name, values in fields.items():
        if name not in hits and any(_shares_a_flagged_value(text_n, v) for v in values):
            hits.add(name)
    return COMPARED, sorted(hits)
