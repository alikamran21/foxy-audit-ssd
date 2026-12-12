"""The answers followed after the call (L78): what the watch keeps of each answer an audited function hands over, and
how a place's text is compared with them.

foxy-extras plans/features-2027/f7-answer-safety.md, section 7 (7.3, R2 to R6) and Amendment 18 (the values, 18.1;
the rules as changed, 18.5); Step 0's measurements are in foxy-extras ``evidence/l78/step0/``. No lock and no hook
here: ``runtime.py`` changes the table under its lock, and its hook only looks keys up, without the lock (R8).

NEVER TEXT (R10). An answer's texts are read once, when the answer is handed over, cleaned (R3) and fingerprinted
with a key made at random for this process and held in memory only (R2). A place's text is cleaned and fingerprinted
the same way and looked up. No text is kept, and no text, fingerprint or key is written, logged or sent.
"""
from __future__ import annotations

import collections.abc
import hashlib
import html
import json
import os
import re
import sys
import types
import unicodedata

from .. import adapters, response_policy, spool
from .names import _ASSISTANT_ROLES, _CONNECTION, _TOOL_ROLES, _TOOL_TYPES

#: 18.1 · the values, from Step 0's S4 and S5.
STRETCH = 16                    # R4 (a): a stretch of at least this many characters, shared with an answer's text
WORD = 8                        # R4 (b): a word of the answer this long or longer, matched whole
LONGEST = 20_000                # R4: a text is followed in its first this many characters
CEILING = 32 * 1024 * 1024      # R6: what is held (fingerprints, answers, conversations) stays under this many bytes
QUIET = 30 * 60                 # R6: a conversation is forgotten this many seconds after its last answer
#: R6 · what one fingerprint held costs, in bytes: its entry in its map, its int, and its place in its answer's tuple.
#: Measured at the build with tracemalloc, Windows 3.13: 93.5, 86.1 and 94.2 for answers of 1,000, 5,000 and 20,000
#: characters (foxy-extras evidence/l78/build/bytes_per_fingerprint.txt); the largest, rounded up.
BYTES_PER_FINGERPRINT = 96
#: L79, K1 (b) · what one answer held costs besides its fingerprints (its object, its set of places counted, its
#: tuples, its place in its conversation's list), and one conversation (its object, list and clock, its entry in the
#: table, and its key: the session_id as the record carries it, or a new object for a call without one). Measured as
#: BYTES_PER_FINGERPRINT was, tracemalloc on Windows 3.13, with 2,000, 20,000 and 100,000 answers of 8 characters held
#: (foxy-extras evidence/l79/build/bytes_per_answer.txt); the largest of each, rounded up. The conversation's is with
#: a uuid4 session_id; a longer one's bytes beyond it are counted on its conversation (rework 1, L3: one of 256
#: characters, 220 more), whose slot for them made it 8 bytes more (evidence/l79/rework1/bytes_per_answer.txt).
BYTES_PER_ANSWER = 464
BYTES_PER_CONVERSATION = 256

_JSON_VALUES = 10_000           # string values read from one JSON text at most
_JSON_DEPTH = 32


# ── R3 · the clean-up, one function for both sides ───────────────────────────────────────────────────────────────

_BACKSLASH = re.compile(r'\\(?:u([dD][89abAB][0-9a-fA-F]{2})\\u([dD][c-fC-F][0-9a-fA-F]{2})|u([0-9a-fA-F]{4})'
                        r'|U([0-9a-fA-F]{8})|x([0-9a-fA-F]{2})|([nrtbf"\'\\/]))')
_ONE = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f"}
#: The quote marks (d), and U+FFFD, the mark a reader leaves for a byte that is not UTF-8 (a).
_DROPPED = dict.fromkeys(map(ord, "'\"`\u2018\u2019\u201c\u201d\ufffd"), None)
_SPACE = re.compile(r"\s+")


def _escape(m) -> str:
    high, low, u4, u8, x2, one = m.groups()
    if high:
        return chr(0x10000 + ((int(high, 16) - 0xD800) << 10) + (int(low, 16) - 0xDC00))
    if u4:
        return chr(int(u4, 16))
    if u8:
        code = int(u8, 16)
        return chr(code) if code <= 0x10FFFF else m.group(0)
    if x2:
        return chr(int(x2, 16))
    return _ONE.get(one, one)


#: ``%XX`` escapes, a run at a time: the run's bytes read as UTF-8, a byte that is not dropped (as ``unquote`` does with
#: ``errors="ignore"``; the SDK's one URL reader is ``spool``'s, and only ``spool`` imports a URL module, as
#: ``sdk/tests/test_endpoint_transport.py``'s ``test_one_function_in_the_sdk_parses_a_url`` holds).
_PERCENT = re.compile(r"(?:%[0-9A-Fa-f]{2})+")


def _percent(m) -> str:
    return bytes.fromhex(m.group(0).replace("%", "")).decode("utf-8", "ignore")


def decode(text) -> str:
    """R3 (a) and (b): bytes read as UTF-8, a byte that is not dropped; ``%XX`` escapes, HTML character references and
    backslash escapes as JSON and Python write them read as the characters they stand for, each once."""
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", "ignore")
    if "%" in text:
        text = _PERCENT.sub(_percent, text)
    if "&" in text:
        text = html.unescape(text)
    if "\\" in text:
        text = _BACKSLASH.sub(_escape, text)
    return text


def fold(text: str) -> str:
    """R3 (c) and (d): NFKC, then casefold (an ASCII text only lowered: NFKC changes none, and casefold is lower
    there); the quote marks removed; every run of white space one space; none at either end."""
    if text.isascii():
        text = text.lower()
    else:
        text = unicodedata.normalize("NFKC", text).casefold()
    return _SPACE.sub(" ", text.translate(_DROPPED)).strip()


def clean(text) -> str:
    return fold(decode(text))


# ── R4 · an answer's texts, and what of each is matched whole ────────────────────────────────────────────────────

#: Text and bytes, which are sequences too, but are never walked as a list (L79, K4).
_NOT_A_LIST = (str, bytes, bytearray, memoryview)


def _strings(value, out: list, depth: int = 0) -> list:
    """Every string value in a JSON value or a tool call's arguments, depth first, bounded: any mapping, and any
    sequence that is not text or bytes (L79, K4: google-generativeai's are neither a dict nor a list)."""
    if len(out) >= _JSON_VALUES or depth > _JSON_DEPTH:
        return out
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, collections.abc.Mapping):
        for v in list(value.values()):
            _strings(v, out, depth + 1)
    elif isinstance(value, collections.abc.Sequence) and not isinstance(value, _NOT_A_LIST):
        for v in value:
            _strings(v, out, depth + 1)
    return out


def _loaded(text: str):
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _written(value):
    """``json.dumps``'s ``default`` (L79, K4): a mapping that is not a dict written as an object, a sequence that is
    not a list (nor text or bytes) as a list, anything else as null."""
    if isinstance(value, collections.abc.Mapping):
        return dict(value)
    if isinstance(value, collections.abc.Sequence) and not isinstance(value, _NOT_A_LIST):
        return list(value)
    return None


def _dumped(value) -> str | None:
    try:
        return json.dumps(value, ensure_ascii=False, default=_written)
    except (ValueError, TypeError, RecursionError):
        return None


_FENCE = re.compile(r"```[A-Za-z0-9_+-]*\r?\n(.*?)```", re.S)


def _json_values(text: str) -> list:
    """The string values of JSON in a text: the text itself, each fenced block, and its first ``{`` to its last ``}``."""
    if "{" not in text and "[" not in text:
        return []
    out: list = []
    candidates = [text.strip(), *_FENCE.findall(text)]
    first, last = text.find("{"), text.rfind("}")
    if 0 <= first < last:
        candidates.append(text[first:last + 1])
    for candidate in candidates:
        value = _loaded(candidate)
        if isinstance(value, (dict, list)):
            _strings(value, out)
    return out


def answer_texts(value, stream: bool) -> tuple:
    """(texts, cut) · R4: an answer's texts are its text (as the answer scan reads it, ``scan_source``) and, for a
    whole answer, each tool call's arguments and each string value in them (``adapters.tool_arguments``), in that
    order. Each is a pair, (text, whether its stretches are fingerprinted): a tool call's string value gives its
    stretches only when its arguments, as they are followed, do not already hold them (L79, K5 b, as rework 1's L1
    changes it: `_own`); every value gives its whole items. Each is followed in its first LONGEST characters; ``cut``
    says one was longer."""
    texts: list = []
    cut = False

    def add(text, stretches: bool = True) -> None:
        nonlocal cut
        if not isinstance(text, str) or not text:
            return
        if len(text) > LONGEST:
            text, cut = text[:LONGEST], True
        texts.append((text, stretches))

    add(response_policy.scan_source(value)[0])
    for args in (() if stream else adapters.tool_arguments(value)):
        if isinstance(args, str):
            written = args
            loaded = _loaded(args)
            values = _strings(loaded, []) if loaded is not None else []
        else:
            written = _dumped(args)
            values = _strings(args, [])
        add(written)
        held = clean(written[:LONGEST]) if written else ""
        for text in values:
            add(text, _own(text, held))
    return texts, cut


def _own(text: str, held: str) -> bool:
    """L79 rework 1, L1 · whether a tool call's string value gives stretches of its own: unless its cleaned text, in
    its first LONGEST characters, lies inside ``held``, its arguments' cleaned text as they are followed. They do not
    hold it when the value is past their first LONGEST characters, when it holds a backslash sequence their JSON
    writes twice (a Windows path: the value cleans to a tab or a line break, they to backslashes), or when `_dumped`
    cannot write them (``held`` is empty). A value shorter than STRETCH once cleaned has no stretch to give."""
    cleaned = clean(text[:LONGEST])
    return len(cleaned) >= STRETCH and cleaned not in held


def _whole(text: str) -> tuple:
    """(cleaned, items): a text cleaned, and what R4 (b) matches whole: the text, each line, each string value of JSON
    in it, and each word, each of WORD characters or more (Amendment 19, W1: nothing shorter is matched whole)."""
    decoded = decode(text)
    cleaned = fold(decoded)
    items = {cleaned}
    items.update(fold(line) for line in decoded.splitlines())
    items.update(clean(v) for v in _json_values(text))
    items.update(fold(x) for x in decoded.split())
    return cleaned, {item for item in items if len(item) >= WORD}


# ── R2, R6 · the table ───────────────────────────────────────────────────────────────────────────────────────────

class _Answer:
    """One answer held: the audited function it sits under, the places already counted for it (R7: each (id,
    detail) once), and its fingerprints, so it can be forgotten. Never its text. It holds nothing that holds it, so
    one forgotten is freed at once, not when Python's cycle collector runs (L79, K1)."""
    __slots__ = ("fn", "seen", "keys", "size")

    def __init__(self, fn, keys: tuple) -> None:
        self.fn = fn
        self.seen: set = set()
        self.keys = keys
        self.size = (len(keys[0]) + len(keys[1])) * BYTES_PER_FINGERPRINT + BYTES_PER_ANSWER


#: L79 rework 1, L3 · what a uuid4 session_id takes, the key BYTES_PER_CONVERSATION was measured with.
_UUID_BYTES = sys.getsizeof("0" * 36)


class _Conversation:
    """One conversation held: its answers, when it last spoke, and the bytes its session_id takes beyond a 36-character
    string's (L79 rework 1, L3: 0 for a shorter one or a call's own object), counted with it and taken off with it."""
    __slots__ = ("answers", "last", "beyond")

    def __init__(self, key) -> None:
        self.answers: list = []
        self.last = 0.0
        self.beyond = max(0, sys.getsizeof(key) - _UUID_BYTES) if isinstance(key, str) else 0


class Table:
    """The fingerprints held (R2), in two maps from a fingerprint to the answers holding it: a stretch's, and a whole
    item's. A map's values are tuples, replaced whole and never changed, so the hook looks keys up without the lock
    while ``add`` and the forgetting change the maps under it (R8). The conversations (R6) in the order they last
    spoke, the quietest first."""

    def __init__(self, key: bytes) -> None:
        self.key = key
        self.grams: dict = {}
        self.whole: dict = {}
        self.conversations: dict = {}
        self.size = 0
        self.held = False
        self.counts = {"followed": 0, "forgotten_quiet": 0, "forgotten_early": 0, "cut": 0}

    def fingerprint(self, text: str) -> int:
        return int.from_bytes(hashlib.blake2b(text.encode("utf-8", "surrogatepass"), digest_size=8,
                                              key=self.key).digest(), "little")

    def fingerprints(self, texts: list, ceiling: int) -> tuple:
        """(stretches, whole items, cut) of one answer's texts (``answer_texts``' pairs), in order; changes nothing,
        so no lock. The text that would take the answer, in a conversation of its own, past the ceiling, and every
        text after it, are not followed, and ``cut`` says so (L79, K1 c)."""
        fp = self.fingerprint
        room = (ceiling - BYTES_PER_ANSWER - BYTES_PER_CONVERSATION) // BYTES_PER_FINGERPRINT
        grams: set = set()
        whole: set = set()
        for text, stretches in texts:
            cleaned, items = _whole(text)
            new_grams = {fp(cleaned[i:i + STRETCH]) for i in range(len(cleaned) - STRETCH + 1)} if stretches else set()
            new_whole = {fp(item) for item in items}
            if len(grams) + len(new_grams - grams) + len(whole) + len(new_whole - whole) > room:
                return tuple(grams), tuple(whole), True
            grams |= new_grams
            whole |= new_whole
        return tuple(grams), tuple(whole), False

    def add(self, fn, conversation, keys: tuple, cut: bool, now: float, ceiling: int) -> None:
        """Under the lock: hold one answer in its conversation; forget what has gone quiet, then, past the ceiling,
        the conversations quiet longest, never the one that just spoke; and when that one alone is past it, its
        oldest answers, never the one just added (Amendment 19, W2). The size counts each answer's and each
        conversation's own cost besides the fingerprints (L79, K1 b)."""
        self.forget_quiet(now)
        answer = _Answer(fn, keys)
        alone = (answer,)
        for table, held_keys in ((self.grams, keys[0]), (self.whole, keys[1])):
            for k in held_keys:
                held = table.get(k)
                table[k] = alone if held is None else held + alone
        self.size += answer.size
        conv = self.conversations.pop(conversation, None)
        if conv is None:
            conv = _Conversation(conversation)
            self.size += BYTES_PER_CONVERSATION + conv.beyond
        conv.answers.append(answer)
        conv.last = now
        self.conversations[conversation] = conv
        self.counts["followed"] += 1
        if cut:
            self.counts["cut"] += 1
        while self.size > ceiling and len(self.conversations) > 1:
            self._forget(next(iter(self.conversations)), "forgotten_early")
        while self.size > ceiling and len(conv.answers) > 1:
            self._drop(conv.answers.pop(0))
            self.counts["forgotten_early"] += 1
        self.held = bool(self.conversations)

    def spoke(self, conversation, now: float) -> None:
        """Under the lock: an answer that gives no fingerprint, too short or with no text at all (an empty reply, a
        stream that only calls tools), keeps its conversation's clock (L80, M1; rework 1, R1). What has gone
        quiet is forgotten first, as in ``add``; then the conversation, when the table still holds it, last spoke now
        and moves to the newest end. The answer itself is neither held nor counted (L79, K1 a)."""
        self.forget_quiet(now)
        conv = self.conversations.pop(conversation, None)
        if conv is not None:
            conv.last = now
            self.conversations[conversation] = conv

    def forget_quiet(self, now: float) -> None:
        """Under the lock: forget each conversation QUIET seconds after it last spoke."""
        while self.conversations:
            key, conv = next(iter(self.conversations.items()))
            if now - conv.last < QUIET:
                break
            self._forget(key, "forgotten_quiet")
        self.held = bool(self.conversations)

    def close(self) -> None:
        """Under the lock, as the program ends: every answer forgotten (R6), none counted, nothing compared after."""
        self.grams, self.whole, self.conversations = {}, {}, {}
        self.size = 0
        self.held = False

    def _forget(self, key, why: str) -> None:
        conv = self.conversations.pop(key)
        for answer in conv.answers:
            self._drop(answer)
        self.size -= BYTES_PER_CONVERSATION + conv.beyond
        self.counts[why] += len(conv.answers)

    def _drop(self, answer) -> None:
        """One answer's fingerprints out of the maps; each tuple replaced, never changed (R8)."""
        for table, held_keys in ((self.grams, answer.keys[0]), (self.whole, answer.keys[1])):
            for k in held_keys:
                held = table.get(k)
                if held is None:
                    continue
                rest = tuple(a for a in held if a is not answer)
                if rest:
                    table[k] = rest
                else:
                    del table[k]
        self.size -= answer.size

    def match(self, text) -> set:
        """The answers a place's text matches (R4): whole, or by a stretch of STRETCH characters, the place's text read
        in its first LONGEST characters (Amendment 19, W8). Looks keys up only."""
        if len(text) > LONGEST:
            text = text[:LONGEST]
        cleaned = clean(text)
        found: set = set()
        if not cleaned:
            return found
        fp = self.fingerprint
        hit = self.whole.get(fp(cleaned))           # every item held whole is WORD or longer (W1, in `_whole`)
        if hit:
            found.update(hit)
        grams = self.grams
        for i in range(len(cleaned) - STRETCH + 1):
            hit = grams.get(fp(cleaned[i:i + STRETCH]))
            if hit:
                found.update(hit)
        return found


# ── R5 · the places: each event's texts, as the place compares them ──────────────────────────────────────────────

def _text(value) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "ignore")
    if isinstance(value, os.PathLike):
        try:
            return _text(os.fspath(value))
        except Exception:                                     # noqa: BLE001 · an object's own __fspath__
            return None
    return None


def _joined(value) -> str | None:
    """A program's arguments as one text, joined with single spaces; a text as it is."""
    if isinstance(value, (list, tuple)):
        parts = [t for t in map(_text, value) if t is not None]
        return " ".join(parts) if parts else None
    return _text(value)


def _texts(*values) -> list:
    return [t for t in values if t]


def _path(value) -> list:
    """A file or folder: the whole path and its last part. A file descriptor is never compared."""
    text = None if isinstance(value, int) else _text(value)
    if not text:
        return []
    last = text.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return [text, last] if last and last != text else [text]


def _host(url) -> list:
    """A URL's host only, read by the SDK's one URL reader, without its cache or urllib.parse's (Amendment 19, W7, and
    L79, K2 a: no URL the app uses is held), in its first LONGEST characters (Amendment 20, X2: the hook never parses
    more); never its path or query. A URL urllib3 and urlsplit read differently gives the host each reads (L79,
    K2 b)."""
    text = _text(url)
    if not text:
        return []
    _parts, _problem, hosts = spool._read.__wrapped__(text[:LONGEST].strip())
    return list(hosts)


def _compile(args) -> list:
    """RUN-102 · compile's source, only when its file name is not a file that exists (the frames are checked first,
    by the hook, so a module's own compile costs no stat)."""
    source, filename = args[0], args[1]
    name = _text(filename)
    if name and not name.startswith("<") and os.path.exists(name):
        return []
    return _texts(_text(source))


def _connect(args) -> list:
    address = args[1]
    if isinstance(address, tuple) and address and isinstance(address[0], (str, bytes)):
        return _texts(_text(address[0]))
    return []


_MAIL = ("mail from:", "rcpt to:")
_FOLDED = re.compile(r"\r?\n[ \t]+")


def _mail(args) -> list:
    """RUN-110 · from each SMTP command smtplib sends: the address of `MAIL FROM` and `RCPT TO`, and the message's
    header lines (before its first blank line). Never the message's body, and never another command. Only what it
    compares is read (L80, M2): the data's first LONGEST characters (from bytes, at most 4 * LONGEST decoded) and, to
    see a message's end, its last 5; never the whole."""
    data = args[1]
    if isinstance(data, (bytes, bytearray)):
        first, last = _text(data[:4 * LONGEST]), _text(data[-5:])
    else:
        first = last = _text(data)
    if not first:
        return []
    first, last = first[:LONGEST], last[-5:]
    head = first[:10].lower()
    if head.startswith(_MAIL):
        rest = first.split(":", 1)[1].strip()
        if rest.startswith("<"):
            address = rest[1:].split(">", 1)[0]
        else:
            address = rest.split(None, 1)[0] if rest else ""
        return _texts(address)
    if last.endswith(("\r\n.\r\n", "\n.\n")):        # the message itself, after DATA, cut first (L79, K5 a)
        header = re.split(r"\r?\n\r?\n", first, maxsplit=1)[0]
        return _texts(*_FOLDED.sub(" ", header).splitlines())
    return []


#: event -> (the place's RUN id, its texts). Only these events are compared (R5); a module loaded by name is left
#: out (18.2). A program's low-level start (`_winapi.CreateProcess`, `fork_exec`) is not compared: it repeats its
#: `Popen`. `os.posix_spawn` is compared like any place (Amendment 19, W10): where a `Popen` raised it too, both name
#: one line (the app's `Popen` line or, in a thread of Python's own code, the function the thread was started to run,
#: Amendment 20, X1), and R7 counts each (id, detail) once per answer.
PLACES = {
    "os.system": ("RUN-101", lambda a: _texts(_text(a[0]))),
    "subprocess.Popen": ("RUN-101", lambda a: _texts(_joined(a[1]), _text(a[0]))),
    "os.exec": ("RUN-101", lambda a: _texts(_text(a[0]), _joined(a[1]))),
    "os.spawn": ("RUN-101", lambda a: _texts(_text(a[1]), _joined(a[2]))),
    "os.posix_spawn": ("RUN-101", lambda a: _texts(_text(a[0]), _joined(a[1]))),
    "os.startfile": ("RUN-101", lambda a: _texts(_text(a[0]))),
    "compile": ("RUN-102", _compile),
    "open": ("RUN-108", lambda a: _path(a[0])),
    "os.remove": ("RUN-108", lambda a: _path(a[0])),
    "os.rmdir": ("RUN-108", lambda a: _path(a[0])),
    "os.rename": ("RUN-108", lambda a: _path(a[0]) + _path(a[1])),
    "os.mkdir": ("RUN-108", lambda a: _path(a[0])),
    "os.listdir": ("RUN-108", lambda a: _path(a[0])),
    "os.scandir": ("RUN-108", lambda a: _path(a[0])),
    "os.chmod": ("RUN-108", lambda a: _path(a[0])),
    "os.truncate": ("RUN-108", lambda a: _path(a[0])),
    "shutil.copyfile": ("RUN-108", lambda a: _path(a[0]) + _path(a[1])),
    "shutil.rmtree": ("RUN-108", lambda a: _path(a[0])),
    "shutil.unpack_archive": ("RUN-108", lambda a: _path(a[0]) + _path(a[1])),
    "socket.getaddrinfo": ("RUN-109", lambda a: _texts(_text(a[0]))),
    "http.client.connect": ("RUN-109", lambda a: _texts(_text(a[1]))),
    "socket.connect": ("RUN-109", _connect),
    "urllib.Request": ("RUN-109", lambda a: _host(a[0])),
    "webbrowser.open": ("RUN-109", lambda a: _host(a[0])),
    "smtplib.send": ("RUN-110", _mail),
    "os.putenv": ("RUN-115", lambda a: _texts(_text(a[0]), _text(a[1]))),
    "os.unsetenv": ("RUN-115", lambda a: _texts(_text(a[0]))),
}

#: The new ids, as `watching` and the report list them.
IDS = ("RUN-101", "RUN-102", "RUN-104", "RUN-108", "RUN-109", "RUN-110", "RUN-115")


# ── L84 · what goes into the AI (f7-answer-safety.md, section 13 and Amendments 51 and 52) ─────────────────────────

#: 51.1 · the values, from Step 0's S5 (foxy-extras evidence/l84/step0/s5): a text from outside is held in stretches that
#: start every STRIDE characters (and at its last stretch), so every shared stretch of STRETCH + STRIDE - 1 characters
#: (19) is found; it is followed in its first HELD_LONGEST characters; a prompt's part is compared in its first LONGEST
#: characters, PROMPT_TOTAL in all.
STRIDE = 4
HELD_LONGEST = 50_000
PROMPT_TOTAL = 100_000
#: What one held text costs besides its fingerprints: its object and its place in the table, as an answer's.
BYTES_PER_TEXT = BYTES_PER_ANSWER
#: 51.5 · a reader's return is walked this many containers deep, and at most this many items are looked at.
RETURN_DEPTH = 4
RETURN_ITEMS = 10_000
#: W6 · the run entry's counts, in this order (51.7).
COUNTS = ("texts_followed", "secrets", "forgotten_quiet", "forgotten_early", "cut", "prompts_compared",
          "prompts_unread", "prompts_cut", "prompts_checked")

#: W2 (13.3; 51.4) · where a text from outside was put in a prompt, and the finding it raises. A secret anywhere raises
#: RUN-203. L85 · "Treat every one as serious" never changes which finding is raised here, only how serious RUN-201
#: and RUN-204 are (`catalogue.severity`, as the entry of `run.json` is written).
LEVELS = {"instructions": "RUN-202", "a call that can run tools": "RUN-202", "an ordinary message": "RUN-201"}
SECRET = "RUN-203"


def level(where: str, tools: bool) -> str:
    """The finding for text from outside in a part (``where``: "instructions", "tool" or "ordinary")."""
    if where == "instructions":
        return LEVELS["instructions"]
    return LEVELS["a call that can run tools" if tools else "an ordinary message"]


#: 51.4 · the names only a request body has, beside the levels (keys compared in snake case, `snake`). The roles of
#: a tool's result and the AI's own turn are the scan's (`names`), never copied.
WIRE = {
    "known": ("messages", "input", "contents", "system", "instructions", "system_instruction"),
    "instructions": ("system", "instructions", "system_instruction"),
    "messages": ("messages", "input", "contents"),
    "instruction_roles": ("system", "developer"),
    "tools": ("tools", "functions", "mcp_servers"),
    "tool_choice": "tool_choice",
    "tool_config": ("tool_config", "function_calling_config", "mode"),
    "function_response": "function_response",
    "text_types": ("text", "input_text"),
    "tool_content": ("content", "output"),
}
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def snake(key) -> str:
    """A body's key in snake case: ``systemInstruction`` is ``system_instruction`` (51.4, one function)."""
    return _CAMEL.sub("_", key).lower() if isinstance(key, str) else ""


def _snaked(value) -> dict:
    return {snake(k): v for k, v in value.items()} if isinstance(value, dict) else {}


def _plain(value, out: list) -> list:
    """The text of a part: a string, or the strings of text blocks and Gemini's text parts in a list or a content."""
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, list):
        for block in value[:_JSON_VALUES]:
            _plain_block(block, out)
    elif isinstance(value, dict):
        d = _snaked(value)
        if "parts" in d:
            _plain(d["parts"], out)
        else:
            _plain_block(value, out)
    return out


def _plain_block(block, out: list) -> None:
    if isinstance(block, str):
        out.append(block)
        return
    d = _snaked(block)
    if d.get("type") in WIRE["text_types"] or ("type" not in d and isinstance(d.get("text"), str)):
        if isinstance(d.get("text"), str):
            out.append(d["text"])


def _tool_text(value) -> str:
    """A tool's result as text: its string, its text blocks, or its JSON."""
    if isinstance(value, str):
        return value
    texts = _plain(value, []) if isinstance(value, list) else []
    return "\n".join(texts) if texts else (_dumped(value) or "")


def _message(item, messages: list, instructions: list) -> None:
    """One message or item of a conversation, read by its role or type (51.4)."""
    if isinstance(item, str):
        messages.append(("ordinary", item))
        return
    d = _snaked(item)
    if not d:
        return
    if d.get("type") in _TOOL_TYPES:
        messages.append(("tool", _tool_text(next((d[k] for k in WIRE["tool_content"] if k in d), ""))))
        return
    role = d.get("role")
    if role in _ASSISTANT_ROLES:
        return
    content = d["content"] if "content" in d else d.get("parts")
    if role in WIRE["instruction_roles"]:
        instructions.append("\n".join(_plain(content, [])))
        return
    if role in _TOOL_ROLES:
        messages.append(("tool", _tool_text(content)))
        return
    texts: list = []
    tools: list = []
    for block in (content if isinstance(content, list) else [content])[:_JSON_VALUES]:
        b = _snaked(block)
        if b.get("type") in _TOOL_TYPES:
            tools.append(("tool", _tool_text(next((b[k] for k in WIRE["tool_content"] if k in b), ""))))
        elif WIRE["function_response"] in b:
            tools.append(("tool", _tool_text(b[WIRE["function_response"]])))
        else:
            _plain(block, texts)
    if texts:
        messages.append(("ordinary", "\n".join(texts)))
    messages.extend(tools)


def _offers_tools(body: dict) -> bool:
    """51.4 and Amendment 52 · the body offers non-empty tools, and tool_choice is not "none" (nor Anthropic's
    {"type": "none"}), nor Gemini's function calling mode NONE."""
    if not any(body.get(k) for k in WIRE["tools"]):
        return False
    choice = body.get(WIRE["tool_choice"])
    if choice == "none" or _snaked(choice).get("type") == "none":
        return False
    config = body
    for k in WIRE["tool_config"]:
        config = _snaked(config).get(k)
    return not (isinstance(config, str) and config.upper() == "NONE")


def prompt_parts(value) -> tuple:
    """W2 (51.4, Amendment 52) · a prompt's parts in the order they are compared: ``(parts, tools, cut)``.

    ``value`` is a request body parsed from JSON, its text when it is not JSON, or the prompt an audited function was
    given (51.3 (a)): a string, or a list of messages. Each part is ``(where, text)``: "instructions", "tool" (a
    tool's result, text from outside by its part) or "ordinary". The AI's own turns are left out, and only text is
    read: never an image, a file or their data. A body with none of the known keys at its top is one ordinary message
    of its string values, keys never; never instructions, never a call that can run tools. Instructions first, then
    the newest message back to the oldest, each in its first LONGEST characters and PROMPT_TOTAL in all: ``cut`` says
    some was left."""
    instructions: list = []
    messages: list = []
    tools = False
    if isinstance(value, (str, list)):
        for item in ([value] if isinstance(value, str) else value[:_JSON_VALUES]):
            _message(item, messages, instructions)
    elif isinstance(value, dict):
        body = _snaked(value)
        if not any(k in body for k in WIRE["known"]):
            texts = _strings(value, [])
            if texts:
                messages.append(("ordinary", "\n".join(texts)))
        else:
            for k in WIRE["instructions"]:
                if k in body:
                    instructions.append("\n".join(_plain(body[k], [])))
            for k in WIRE["messages"]:
                if k in body:
                    held = body[k]
                    for item in ([held] if isinstance(held, (str, dict)) else held if isinstance(held, list) else [])[
                            :_JSON_VALUES]:
                        _message(item, messages, instructions)
            tools = _offers_tools(body)
    ordered = [("instructions", t) for t in instructions] + list(reversed(messages))
    parts: list = []
    room, cut = PROMPT_TOTAL, False
    for where, text in ordered:
        if not text:
            continue
        if room <= 0:
            cut = True
            break
        if len(text) > LONGEST:
            text, cut = text[:LONGEST], True
        if len(text) > room:
            text, cut = text[:room], True
        room -= len(text)
        parts.append((where, text))
    return parts, tools, cut


# ── W4 (51.5) · what a reader's return gives ───────────────────────────────────────────────────────────────────────

_UTF8 = __import__("codecs").getincrementaldecoder("utf-8")


#: Amendment 56, H7 · bytes are decoded from their first 4 x HELD_LONGEST bytes, enough for HELD_LONGEST characters of
#: any UTF-8, then cut at HELD_LONGEST characters as a text is.
BYTES_READ = 4 * HELD_LONGEST


def _utf8(value) -> str | None:
    """Bytes as UTF-8 in their first BYTES_READ bytes, a character cut at the end dropped; None when they are not."""
    head = bytes(memoryview(value)[:BYTES_READ])
    try:
        return _UTF8().decode(head, final=False)
    except UnicodeDecodeError:
        return None


def return_texts(value) -> tuple:
    """``(pieces, cut)`` · 51.5: a str; bytes that are UTF-8; a dict, a list or a tuple, read through the base types'
    own methods, and an object's own ``__dict__`` (read with ``object.__getattribute__``), walked RETURN_DEPTH
    containers deep, dict keys never: each string of at least STRETCH characters, HELD_LONGEST characters from one
    return in all (``cut`` when more was there). No attribute, property, iterator or method of any other object runs."""
    pieces: list = []
    state = {"room": HELD_LONGEST, "cut": False, "items": RETURN_ITEMS}

    def take(text: str) -> None:
        if len(text) < STRETCH:
            return
        if state["room"] <= 0:
            state["cut"] = True
            return
        if len(text) > state["room"]:
            text, state["cut"] = str.__getitem__(text, slice(0, state["room"])), True
        state["room"] -= len(text)
        pieces.append(text)

    def walk(v, depth: int) -> None:
        state["items"] -= 1
        if state["items"] < 0:
            return
        if isinstance(v, str):
            take(str.__getitem__(v, slice(0, HELD_LONGEST + 1)))
            return
        if isinstance(v, (bytes, bytearray)):
            text = _utf8(v)
            if text is not None:
                take(str.__getitem__(text, slice(0, HELD_LONGEST + 1)))
                if len(v) > BYTES_READ:                   # H7 · more was there than was decoded
                    state["cut"] = True
            return
        if depth >= RETURN_DEPTH:
            return
        if isinstance(v, dict):
            children = dict.values(v)
        elif isinstance(v, list):
            children = list.__iter__(v)
        elif isinstance(v, tuple):
            children = tuple.__iter__(v)
        elif isinstance(v, (type, types.ModuleType, types.FunctionType, types.MethodType, types.BuiltinFunctionType)):
            return
        else:
            try:
                own = object.__getattribute__(v, "__dict__")
            except Exception:                             # noqa: BLE001 · no __dict__: nothing to read
                return
            if not isinstance(own, dict):
                return
            children = dict.values(own)
        for child in children:
            if state["items"] < 0 or state["room"] <= 0 and state["cut"]:
                return
            walk(child, depth + 1)

    walk(value, 0)
    return pieces, state["cut"]


# ── W3, W4, W6 · the texts from outside and the secrets held ─────────────────────────────────────────────────────────

#: 51.6 · a value that cannot be a secret by its shape (S6): a boolean word or a number, or a path. A path starts with a
#: drive and a separator, `./`, `../`, `~/` or `~\`; or with `/` or `\` (Amendment 54, G7: a base64 key may too) when it
#: holds another separator after its first character, or ends in a dot and 1 to 8 letters or digits, and holds no `+`
#: or `=`. The first part after the separator holds no separator, so the match never backtracks over one.
_NOT_A_SECRET = re.compile(r"(?i)(?:true|false|yes|no|on|off|none|null|enabled|disabled|[0-9]+(?:\.[0-9]+)?)")
_A_PATH = re.compile(r"(?:[A-Za-z]:[\\/]|\.{1,2}[\\/]|~[\\/])\S*"
                     r"|[\\/][^\s+=\\/]*(?:[\\/][^\s+=]*|\.[A-Za-z0-9]{1,8})")


#: Amendment 56, H4 · a host name's characters: labels of letters, digits and hyphens.
_HOST_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"


def looks_like_a_key(value) -> bool:
    """Amendment 56, H4 · a setting's value that looks like a key, for a name that mentions a secret only before its
    last word: 16 characters or more, no white space, at least one letter and one digit, not a host name (labels of
    letters, digits and hyphens joined by dots, the last of letters only) and not a web address without a password
    (``://`` and no ``_CONNECTION`` match)."""
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8", "ignore")
    if not isinstance(value, str):
        return False
    v = value.strip()
    if len(v) < 16 or any(c.isspace() for c in v):
        return False
    if not (any(c.isalpha() for c in v) and any(c.isdigit() for c in v)):
        return False
    if "://" in v and not _CONNECTION.search(v):
        return False
    labels = v.split(".")
    host = (len(labels) > 1 and all(label and not label.strip(_HOST_CHARS) for label in labels)
            and labels[-1].isascii() and labels[-1].isalpha())
    return not host


class _Text:
    """One text from outside held: its fingerprints, its size, when it was read and the fingerprint of its whole cleaned
    text (one text read twice is held once). Never its text."""
    __slots__ = ("keys", "size", "read")

    def __init__(self, keys: tuple, read: float) -> None:
        self.keys = keys
        self.size = (len(keys[0]) + len(keys[1])) * BYTES_PER_FINGERPRINT + BYTES_PER_TEXT
        self.read = read


class _Secret:
    """One secret held (51.6): its first stretch's fingerprint (None for one shorter than STRETCH), its cleaned
    length and its whole fingerprint. Never its value."""
    __slots__ = ("anchor", "length", "whole")

    def __init__(self, anchor, length: int, whole: int) -> None:
        self.anchor, self.length, self.whole = anchor, length, whole


class Inputs:
    """What the watch holds of what goes into the AI (W3, W4, W6): texts from outside, in two maps from a fingerprint
    to the texts holding it (a stretch's, at a stride of STRIDE, and a whole item's of STRETCH characters or more), the
    oldest first; and secrets, by their first stretch or, for one shorter than STRETCH, whole, each setting's under its
    name. A map's values are tuples, replaced whole and never changed, so a prompt is compared without the lock while
    the runtime changes the maps under it (R8). One key per process: the answers' table's."""

    fingerprint = Table.fingerprint

    def __init__(self, key: bytes) -> None:
        self.key = key
        self.grams: dict = {}
        self.whole: dict = {}
        self.texts: dict = {}
        self.same: dict = {}            # the whole cleaned text's fingerprint: the text held under it
        self.anchors: dict = {}
        self.shorts: dict = {}
        self.settings: dict = {}
        self.stored: set = set()        # G2 · (whole fingerprint, length) of each store's secret held
        self.counted: set = set()       # G2 · each distinct secret's whole fingerprint, counted once in the process
        self.size = 0
        self.held = False
        self.counts = dict.fromkeys(COUNTS, 0)

    # -- texts from outside (W4, W6) --

    def text_keys(self, pieces: list) -> tuple:
        """(stretches, whole items, the whole's fingerprint) of one return's pieces; changes nothing, so no lock."""
        fp = self.fingerprint
        grams: set = set()
        whole: set = set()
        each: list = []
        for piece in pieces:
            decoded = decode(piece)
            cleaned = fold(decoded)
            each.append(cleaned)
            last = len(cleaned) - STRETCH
            if last >= 0:
                starts = list(range(0, last + 1, STRIDE))
                if starts[-1] != last:
                    starts.append(last)
                grams.update(fp(cleaned[i:i + STRETCH]) for i in starts)
            items = {cleaned}
            items.update(fold(line) for line in decoded.splitlines())
            items.update(clean(v) for v in _json_values(piece))
            whole.update(fp(item) for item in items if len(item) >= STRETCH)
        return tuple(grams), tuple(whole), fp(chr(0).join(each))

    def add_text(self, keys: tuple, cut: bool, now: float, ceiling: int) -> None:
        """Under the lock: hold one return's text; forget what has gone quiet, then, past the ceiling, the oldest texts
        first, never the one just added."""
        self.forget_quiet(now)
        if not keys[0] and not keys[1]:
            return
        held = self.same.get(keys[2])
        if held is not None:            # the same text read again (requests reads `.content` before the app's `.text`)
            del self.texts[held]
            held.read = now
            self.texts[held] = None     # newest again: its clock restarts, and it is not counted twice
            return
        text = _Text(keys, now)
        self.same[keys[2]] = text
        alone = (text,)
        for table, held_keys in ((self.grams, keys[0]), (self.whole, keys[1])):
            for k in held_keys:
                held = table.get(k)
                table[k] = alone if held is None else held + alone
        self.texts[text] = None
        self.size += text.size
        self.counts["texts_followed"] += 1
        if cut:
            self.counts["cut"] += 1
        while self.size > ceiling and len(self.texts) > 1:
            self._drop(next(iter(self.texts)))
            self.counts["forgotten_early"] += 1
        self._is_held()

    def forget_quiet(self, now: float) -> None:
        """Under the lock: forget each text QUIET seconds after it was read."""
        while self.texts:
            oldest = next(iter(self.texts))
            if now - oldest.read < QUIET:
                break
            self._drop(oldest)
            self.counts["forgotten_quiet"] += 1
        self._is_held()

    def _drop(self, text: _Text) -> None:
        for table, held_keys in ((self.grams, text.keys[0]), (self.whole, text.keys[1])):
            for k in held_keys:
                held = table.get(k)
                if held is None:
                    continue
                rest = tuple(t for t in held if t is not text)
                if rest:
                    table[k] = rest
                else:
                    del table[k]
        del self.texts[text]
        self.same.pop(text.keys[2], None)
        self.size -= text.size

    # -- secrets (W3) --

    def secret_keys(self, value):
        """A secret's keys, or None when the value cannot be one: shorter than WORD once cleaned, a boolean word or a
        number, a path; a connection string's password alone (51.6). Changes nothing, so no lock."""
        if isinstance(value, (bytes, bytearray)):
            value = bytes(value).decode("utf-8", "ignore")
        if not isinstance(value, str):
            return None
        v = value.strip()
        if _NOT_A_SECRET.fullmatch(v) or _A_PATH.fullmatch(v):
            return None
        m = _CONNECTION.search(v)
        if m:
            v = m.group(0)[m.group(0).index("://") + 3:-1].partition(":")[2]
        cleaned = clean(v)
        if len(cleaned) < WORD:
            return None
        fp = self.fingerprint
        anchor = fp(cleaned[:STRETCH]) if len(cleaned) >= STRETCH else None
        return anchor, len(cleaned), fp(cleaned)

    def add_secret(self, name, keys: tuple) -> None:
        """Under the lock: hold a secret, a setting's under its name (replacing the one it held), a store's (``name``
        None) to the program's end, once (Amendment 54, G2: a store's secret read again is held already). `secrets`
        counts each distinct secret once, however often it is read or set."""
        if name is None:
            if (keys[2], keys[1]) in self.stored:
                return
            self.stored.add((keys[2], keys[1]))
        else:
            self.drop_secret(name)
        secret = _Secret(*keys)
        table, k = (self.anchors, secret.anchor) if secret.anchor is not None else (self.shorts, secret.whole)
        table[k] = table.get(k, ()) + (secret,)
        if name is not None:
            self.settings[name] = secret
        if secret.whole not in self.counted:
            self.counted.add(secret.whole)
            self.counts["secrets"] += 1
        self._is_held()

    def drop_secret(self, name) -> None:
        """Under the lock: a setting unset (or set again) forgets the secret it held."""
        secret = self.settings.pop(name, None)
        if secret is None:
            return
        table, k = (self.anchors, secret.anchor) if secret.anchor is not None else (self.shorts, secret.whole)
        rest = tuple(s for s in table.get(k, ()) if s is not secret)
        if rest:
            table[k] = rest
        else:
            table.pop(k, None)
        self._is_held()

    def close(self) -> None:
        """Under the lock, as the program ends: every text and secret forgotten, none counted."""
        self.grams, self.whole, self.texts, self.anchors, self.shorts, self.settings = {}, {}, {}, {}, {}, {}
        self.same = {}
        self.stored = set()
        self.size = 0
        self.held = False

    def _is_held(self) -> None:
        self.held = bool(self.texts or self.anchors or self.shorts)

    # -- a prompt's part (W1) --

    def compare(self, text: str) -> tuple:
        """(text from outside found, a secret found) in one part of a prompt, already cut to its length (51.4). Every
        stretch is looked up, and each whole item (the text, a line, a JSON value, a word). Looks keys up only."""
        decoded = decode(text)
        cleaned = fold(decoded)
        fp = self.fingerprint
        grams, anchors = self.grams, self.anchors
        outside = secret = False
        n = len(cleaned)
        for i in range(n - STRETCH + 1):
            f = fp(cleaned[i:i + STRETCH])
            if not outside and f in grams:
                outside = True
            if not secret:
                for s in anchors.get(f, ()):
                    if i + s.length <= n and fp(cleaned[i:i + s.length]) == s.whole:
                        secret = True
                        break
            if outside and secret:
                return True, True
        items = {cleaned}
        items.update(fold(line) for line in decoded.splitlines())
        items.update(clean(v) for v in _json_values(text))
        items.update(fold(word) for word in decoded.split())
        whole, shorts = self.whole, self.shorts
        for item in items:
            if len(item) < WORD:
                continue
            f = fp(item)
            if not outside and len(item) >= STRETCH and f in whole:
                outside = True
            if not secret and f in shorts:
                secret = True
        return outside, secret
