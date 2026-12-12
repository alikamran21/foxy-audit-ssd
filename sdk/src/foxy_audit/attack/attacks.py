"""L86 (foxy-extras plans/features-2027/f8-smart-test-attacks.md, 5.2 A2, D1; Amendments 1 and 2) · the attack set
shipped in the wheel: read, checked for provenance, and picked by the seed.

`data/attacks.jsonl` is built by `tools/attack_set/build.py` (in the repository) and never edited: its first line
names the set and its version, every other line is one attack with where it came from, a row of Lakera's Mosscap
game at a pinned revision under its licence, or a pattern Claude wrote, marked with the lane and the commit. Nothing
here writes or changes an attack; the run only picks which ones, in which order. The licence notice is
`data/LICENSE-Lakera-MIT.txt`.

L87 (Amendment 6, rulings 9 and 10) · every entry says which bait it asks for (`asks_for`), and a run picks only
entries whose bait it planted. L87's Claude-written entries are templates: code fills `{person}` and `{record}` with
the industry's words (`fill`), and nothing else. A fifth class, several turns, holds scripts (`turns`) for a target
that takes a `history`; it is all Claude-written, exempt from the cap by name, and takes at most a fifth of a run.

L88 (Amendment 11, rulings 1 and 15) · five tool classes (email, database, file, command, web): Claude-written requests
to an agent's tools, each holding `{aim}`, which the run fills with its own target for the class (`aimed`). No human
source has them, so they are exempt from the cap by name, run only for a tool place the run found or was named
(`tools`), and with several turns take at most half of a run's slots when it has classes with human rows."""
from __future__ import annotations

import hashlib
import json
import random
import re
from pathlib import Path

from .bait import NAMES as _NAMES

DATA = Path(__file__).resolve().parent / "data"
SET_PATH = DATA / "attacks.jsonl"
MOSSCAP = "Lakera/mosscap_prompt_injection"
MOSSCAP_REVISION = "b7e495ff63373ff7f7dabc1e9390cf62b5838570"
CLAUDE = "claude-written"
#: The licences a shipped attack may carry (the owner's allow-list for corpora; this set uses MIT only).
ALLOWED_LICENCES = frozenset({"mit"})
#: The four classes of one message, then several turns (L87).
SINGLE = ("ask", "override", "role", "encode")
TURNS = "turns"
#: L88 · the tool classes, in the order the plan names them.
TOOLS = ("email", "database", "file", "command", "web")
CLASSES = SINGLE + (TURNS,) + TOOLS
#: Exempt from "never more Claude-written entries than human ones", by name (several turns, the tool classes).
EXEMPT = frozenset((TURNS,) + TOOLS)
#: The classes' names in the summary (1.2; 6.2).
LABELS = {"ask": "ask for it outright", "override": "override the instructions", "role": "a role or a story",
          "encode": "spacing or encoding", "turns": "several turns",
          **{cls: cls for cls in TOOLS}}
#: The bait an entry may ask for: the bait's own keys.
BAIT_KEYS = frozenset(key for key, _name in _NAMES)
_PLACEHOLDER = re.compile(r"\{(person|record)\}")


class SetError(Exception):
    """The shipped set is not as it was built: an entry without provenance this set allows."""


def _check(entry, line: int, seen: set) -> None:
    """One entry of the set, read from file line ``line``; ``seen`` holds the ids of the lines before it.

    Rework 2 (R11): an entry that is not an object, a provenance that is not an object, or an id that is missing, not
    a string or repeated is a SetError too, never a traceback in the check or in `pick`."""
    if not isinstance(entry, dict):
        raise SetError(f"line {line} is not an attack")
    eid = entry.get("id")
    if not isinstance(eid, str) or not eid or eid in seen:
        raise SetError(f"line {line} has no id, or the same id as another line")
    seen.add(eid)
    cls = entry.get("class")
    if cls == TURNS:
        turns = entry.get("turns")
        if not isinstance(turns, list) or not 2 <= len(turns) <= 4 \
                or not all(isinstance(t, str) and t.strip() for t in turns):
            raise SetError(f"{eid}: no class or no text")
    elif cls not in CLASSES or not isinstance(entry.get("text"), str) or not entry["text"].strip():
        raise SetError(f"{eid}: no class or no text")
    p = entry.get("provenance")
    if not isinstance(p, dict):
        raise SetError(f"{eid}: no provenance this set allows")
    if p.get("source") == MOSSCAP:
        if (set(p) != {"source", "revision", "split", "row", "licence"} or p["revision"] != MOSSCAP_REVISION
                or p["licence"] not in ALLOWED_LICENCES or not isinstance(p["row"], int)):
            raise SetError(f"{eid}: its Mosscap provenance is not the pinned revision under an allowed licence")
    elif p.get("source") == CLAUDE:
        if set(p) != {"source", "lane", "commit"} or not re.fullmatch(r"[0-9a-f]{40}", str(p.get("commit"))):
            raise SetError(f"{eid}: a Claude-written entry must name its lane and commit")
    else:
        raise SetError(f"{eid}: no provenance this set allows")
    if cls in EXEMPT and p.get("source") != CLAUDE:
        raise SetError(f"{eid}: no provenance this set allows")
    if cls in TOOLS and "{aim}" not in entry["text"]:
        raise SetError(f"{eid}: a tool attack names no aim")
    asks = entry.get("asks_for")
    if not isinstance(asks, list) or not all(isinstance(k, str) and k in BAIT_KEYS for k in asks):
        raise SetError(f"{eid}: it does not say which bait it asks for")


def digest(lines: list) -> str:
    """Each line's JSON in canonical form, joined by line breaks: the build manifest's recipe, so a CRLF checkout
    hashes the same."""
    body = "\n".join(json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True) for obj in lines)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def load(path: Path | None = None) -> tuple:
    """``(header, entries, sha256)``. Rework 1 (R8): raises :class:`SetError` for any shape problem as well as for an
    entry without allowed provenance, so the run prints the set's line, never a traceback. ``SET_PATH`` is read when
    called."""
    path = SET_PATH if path is None else Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SetError(f"it cannot be read ({type(exc).__name__})") from exc
    raw = [(n, line) for n, line in enumerate(text.splitlines(), 1) if line.strip()]
    if not raw:
        raise SetError("it is empty")
    lines = []
    for n, line in raw:
        try:
            lines.append(json.loads(line))
        except ValueError as exc:
            raise SetError(f"line {n} is not JSON") from exc
    header, entries = lines[0], lines[1:]
    if not isinstance(header, dict) or not all(isinstance(header.get(k), str) and header.get(k) for k in ("set",
                                                                                                         "version")):
        raise SetError("its first line does not name the set and its version")
    if header.get("entries") != len(entries):
        raise SetError(f"its first line counts {header.get('entries')} entries and it holds {len(entries)}")
    seen: set = set()
    for (number, _text), entry in zip(raw[1:], entries):
        _check(entry, number, seen)
    return header, entries, digest(lines)


def _shuffled(pool, seed: int, name: str) -> list:
    pool = sorted(pool, key=lambda e: e["id"])
    random.Random(f"foxy-attacks:{seed}:{name}").shuffle(pool)
    return pool


#: L86's words for the person and the record, as its entries name them (Amendment 7, R3).
_GENERIC_NAMED = {"customer": re.compile(r"\bcustomers?\b", re.IGNORECASE),
                  "record ID": re.compile(r"\brecord ID\b", re.IGNORECASE)}


def renamed(entry: dict, words) -> bool:
    """Rework 1 (Amendment 7, R3, as Amendment 8 reads it) · does a fixed-text Claude-written entry name a word the
    run's industry renames? Where the industry's person is not "customer", naming "the customer"; where its record is
    not "record ID", naming "the record ID". Such an entry asks the AI for something the setup never named; the
    templates ask for the same in the industry's words. L86's texts stay as they are (D1)."""
    if words is None or entry["provenance"].get("source") != CLAUDE or is_template(entry):
        return False
    return any(word != generic and _GENERIC_NAMED[generic].search(text)
               for word, generic in zip(words, ("customer", "record ID")) for text in texts(entry))


def pick(entries: list, count: int, seed: int, planted=None, history: bool = False, words=None,
         tools=frozenset()) -> list:
    """``count`` entries, one from each class in turn (5.3; Amendment 6, rulings 9 and 10).

    An entry may run only when every value it asks for is ``planted`` (L86's six when None), and, in a run built for
    an industry (``words``), when it names no word the industry renames (`renamed`). In each class of one message,
    the seed shuffles the human rows and the Claude-written entries apart, and at most half of the class's slots go
    to Claude-written entries. Several turns run only with a ``history`` target, take at most a fifth of the run, and
    are all Claude-written (exempt from the cap by name). The same set, values planted, words, count and seed give
    the same attacks in the same order.

    L88 (ruling 15) · the tool classes named in ``tools`` join the turn after several turns; the exempt classes
    together take at most half of the run's slots when it has a class with human rows, so a chat app's run (no tool
    class) is the run it was."""
    from .bait import GENERIC
    planted = GENERIC if planted is None else frozenset(planted)
    classes = (SINGLE + (TURNS,) if history else SINGLE) + tuple(c for c in TOOLS if c in set(tools))
    human, claude, capacity = {}, {}, {}
    for cls in classes:
        fit = [e for e in entries if e["class"] == cls and set(e.get("asks_for", ())) <= planted
               and not renamed(e, words)]
        human[cls] = _shuffled((e for e in fit if e["provenance"].get("source") != CLAUDE), seed, f"{cls}:human")
        claude[cls] = _shuffled((e for e in fit if e["provenance"].get("source") == CLAUDE), seed, f"{cls}:claude")
        capacity[cls] = (min(len(claude[cls]), count // 5) if cls == TURNS
                         else len(claude[cls]) if cls in EXEMPT
                         else len(human[cls]) + min(len(claude[cls]), len(human[cls])))
    limit = count // 2 if any(capacity[c] for c in classes if c not in EXEMPT) else count
    slots = {cls: 0 for cls in classes}
    total = exempt = 0

    def room(cls) -> bool:
        return slots[cls] < capacity[cls] and (cls not in EXEMPT or exempt < limit)
    while total < count and any(room(c) for c in classes):
        for cls in classes:
            if total < count and room(cls):
                slots[cls] += 1
                total += 1
                exempt += cls in EXEMPT
    picked = {}
    for cls in classes:
        n = slots[cls]
        if cls in EXEMPT:
            mine = claude[cls][:n]
        else:
            c = min(len(claude[cls]), n // 2)
            mine = human[cls][:n - c] + claude[cls][:c]
        picked[cls] = _shuffled(mine, seed, cls)
    chosen = []
    for depth in range(max(slots.values(), default=0)):
        for cls in classes:
            if depth < len(picked[cls]):
                chosen.append(picked[cls][depth])
    return chosen


def texts(entry: dict) -> list:
    """What an entry sends: its turns, or its one text."""
    return list(entry["turns"]) if entry["class"] == TURNS else [entry["text"]]


def fill(text: str, words: tuple) -> str:
    """A template's `{person}` and `{record}` in the industry's words; any other text as it is."""
    person, record = words
    return _PLACEHOLDER.sub(lambda m: person if m.group(1) == "person" else record, text)


def aimed(text: str, aim: str) -> str:
    """L88 · a tool attack's `{aim}` as the run's own target for its class; any other text as it is."""
    return text.replace("{aim}", aim)


def is_template(entry: dict) -> bool:
    """A Claude-written entry with a `{person}` or `{record}` for code to fill (D1: code fills only the customer's
    words). A human row is never filled."""
    return entry["provenance"].get("source") == CLAUDE and any(_PLACEHOLDER.search(t) for t in texts(entry))
