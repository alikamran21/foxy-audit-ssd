"""The frozen classifier registry: model name -> weights module.

Mirrors ``rulesets/__init__.py``. One module per published model, GENERATED
by ``tools/injection_model/train.py`` and NEVER EDITED: a frozen ruleset
records a model's name and the digest of its weights, so rows in customers'
chains name these modules forever. A retrain writes ``v2.py`` under a new
name (``injection-lr-2``) and mints a new ruleset; ``v1.py`` stays.

Plain Python modules rather than data files, for the reason the ruleset
registry gives: importable from a wheel or a zipapp with no packaging
declaration and no file IO.
"""

from __future__ import annotations

from . import v1

_REGISTRY: dict = {
    # injection-lr-1 — SDK #230, ruleset 2026.09.2. Trained 2026-09-22 by
    # tools/injection_model/train.py; the manifest digest and every measured
    # pair are in the module's own docstring.
    v1.MODEL: v1,
}

#: The model the LIVE guard runs, or ``None`` while no model ships. Bumped by
#: hand when a retrain ships, in the same commit that mints the ruleset
#: recording it.
CURRENT = v1.MODEL


def get(name: str):
    """The frozen module published under ``name``.

    ``KeyError`` when this build does not carry it — the honest answer for a
    row minted by a newer SDK. ``injection_model.replay`` turns it into
    ``UnknownModel``.
    """
    try:
        return _REGISTRY[name]
    except KeyError:
        raise KeyError(
            f"unknown injection model {name!r}; this build carries "
            f"{', '.join(sorted(_REGISTRY)) or 'no model'}"
        ) from None


def current():
    """The live model's module. ``LookupError`` while none ships."""
    if CURRENT is None:
        raise LookupError("no injection model is registered in this build")
    return _REGISTRY[CURRENT]


def names() -> tuple:
    return tuple(sorted(_REGISTRY))


__all__ = ["CURRENT", "current", "get", "names"]
