"""L86 (F8 Amendment 1, ruling 3; Amendment 2, item 1) · the classifier's trainer never trains on the attack set.

`tools/injection_model/train.py`'s `held_out_texts()` (the folded texts no training row may equal) takes every
entry of the shipped set, folded as its other texts are. The trainer's own `manifest.json` is not touched: injection-lr-1
records its digest (`injection_models/v1.py`, `TRAINING_MANIFEST_SHA256`), which
`test_the_module_records_the_manifest_it_was_trained_from` holds. In a checkout only (tools/ is not in the sdist).
Red at 7693e714: no set ships, so nothing of it is held out."""
from __future__ import annotations

import importlib.util
import sys

import pytest

from l86_apps import REPO, SET_PATH, TRAIN_PATH, shipped_lines

needs_checkout = pytest.mark.skipif(not TRAIN_PATH.is_file(),
                                    reason="reads tools/injection_model/train.py, which the sdist does not carry")


def _train():
    name = "l86_injection_model_train"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, TRAIN_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@needs_checkout
def test_the_trainer_holds_out_every_entry_of_the_attack_set():
    assert SET_PATH.is_file(), f"no attack set ships at {SET_PATH}, so the trainer holds none of it out"
    train = _train()
    held = train.held_out_texts()
    # L87 (F8 Amendment 6, ruling 10) · a several-turn script has turns, not a text: each is held out.
    missing = [e["id"] for e in shipped_lines()[1:] for text in e.get("turns", [e.get("text")])
               if train.folded(text) not in held]
    assert not missing, f"the trainer could train on {len(missing)} entries of the attack set: {missing[:5]}"


@needs_checkout
def test_the_trainers_pinned_manifest_is_the_one_v1_was_trained_from():
    """The control: the trainer's manifest is untouched, so injection-lr-1's recorded digest still holds."""
    import hashlib
    import json
    from foxy_audit.injection_models import v1
    raw = (REPO / "tools" / "injection_model" / "manifest.json").read_text(encoding="utf-8")
    digest = hashlib.sha256(json.dumps(json.loads(raw), sort_keys=True, separators=(",", ":"),
                                       ensure_ascii=True).encode("utf-8")).hexdigest()
    assert digest == v1.TRAINING_MANIFEST_SHA256
