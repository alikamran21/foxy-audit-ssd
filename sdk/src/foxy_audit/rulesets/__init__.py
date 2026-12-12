"""The published ruleset registry: version string -> frozen definition.

One module per version, each written once and never edited. They are plain
Python dict literals rather than JSON data files on purpose — a module is
guaranteed to be importable from a wheel or a zipapp with no packaging
declaration, no file IO and no ``importlib.resources`` dance, and this registry
has to be readable in every environment a customer's SDK runs in.

Adding a version is two lines here plus the new frozen module. Removing one is
never correct: rows in customers' chains name these strings.
"""

from __future__ import annotations

from . import (v2026_08_1, v2026_08_2, v2026_08_3, v2026_08_4, v2026_08_5,
               v2026_09_1, v2026_09_2, v2026_09_3, v2026_11_1)

_REGISTRY = {
    v2026_08_1.VERSION: v2026_08_1.DEFINITION,
    v2026_08_2.VERSION: v2026_08_2.DEFINITION,
    v2026_08_3.VERSION: v2026_08_3.DEFINITION,
    v2026_08_4.VERSION: v2026_08_4.DEFINITION,
    # 2026.08.5 — SDK #230. The injection rules gain derived VIEWS
    # (`prompt_views`), four match shapes on `ignore_previous`, and the
    # `multilingual_override` id. Added here, never in place of the line above
    # it: .4 keeps its entry because rows in customers' chains name it.
    v2026_08_5.VERSION: v2026_08_5.DEFINITION,
    # 2026.09.1 — SDK #219. The card validator becomes
    # "luhn+iin+distinct+suffix": the same gate, also tried from each separator
    # boundary inside the candidate, so a stray separated digit in front of a
    # PAN no longer hides it. Added, never in place of .5.
    v2026_09_1.VERSION: v2026_09_1.DEFINITION,
    # 2026.09.2 — SDK #230, part two. The injection family gains the `folded`
    # view (look-alike letters folded to ASCII by a recorded table) and the
    # local statistical classifier `injection.classifier`, recorded as a
    # top-level `prompt_classifier` key. Added, never in place of .1.
    v2026_09_2.VERSION: v2026_09_2.DEFINITION,
    # 2026.09.3 — SDK #225. The card validator becomes
    # "luhn+iin2+length+distinct+suffix+nouuid": a second issuer table with
    # RuPay and every network's PAN lengths, longest prefix deciding the
    # issuer, and a UUID-shaped candidate rejected. Added, never in place of
    # .2 — the old table and the four older names are untouched.
    v2026_09_3.VERSION: v2026_09_3.DEFINITION,
    # 2026.11.1 · L64. Health data: `health_id` (health identifier formats with
    # their check digits, behind anchor words), `date_of_birth` (an anchored date)
    # and `health_info` (a frozen word list beside an identifier on the same side).
    # Three detectors added, never in place of .3, which is untouched.
    v2026_11_1.VERSION: v2026_11_1.DEFINITION,
}


def get(version: str) -> dict:
    """The frozen definition for ``version``.

    ``KeyError`` when this build does not carry it — the honest answer for a row
    minted by a newer SDK. Replaying the wrong rules would be worse than saying
    so.
    """
    try:
        return _REGISTRY[version]
    except KeyError:
        raise KeyError(
            f"unknown ruleset version {version!r}; this build carries "
            f"{', '.join(sorted(_REGISTRY))}"
        ) from None


def versions() -> tuple[str, ...]:
    return tuple(sorted(_REGISTRY))


__all__ = ["get", "versions"]
