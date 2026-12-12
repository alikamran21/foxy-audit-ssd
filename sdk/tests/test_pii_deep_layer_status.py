"""#7 · the optional deep-NLP layer says what happened to it.

The memo in ``pii._presidio_signals`` is sticky by design; the defect was that
it was SILENT. A customer who installed ``foxy-audit[pii]`` but lacked the
spaCy model got regex-only detection with no signal anywhere. Hermetic: the
``presidio_analyzer`` module is stubbed into ``sys.modules``.
"""

from __future__ import annotations

import logging
import sys
import types

import pytest

from foxy_audit import pii


@pytest.fixture
def fresh(monkeypatch):
    """The layer untried, as a new process has it."""
    monkeypatch.setattr(pii, "_PRESIDIO", None)
    monkeypatch.setattr(pii, "_PRESIDIO_STATUS", {"state": "not_tried", "reason": "", "errors": 0})
    monkeypatch.delitem(sys.modules, "presidio_analyzer", raising=False)


def _stub(engine_factory):
    module = types.ModuleType("presidio_analyzer")
    module.AnalyzerEngine = engine_factory
    return module


def test_an_installed_layer_that_fails_to_load_warns_once_naming_the_type(fresh, monkeypatch, caplog):
    """The scenario the entry names: the extra is installed, the model is not.
    Reproduced at 1c26128: `_PRESIDIO -> False | logged: ''`."""
    class _NoModel:
        def __init__(self):
            raise OSError("[E050] Can't find model 'en_core_web_lg'")

    monkeypatch.setitem(sys.modules, "presidio_analyzer", _stub(_NoModel))
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        assert pii._presidio_signals("John Smith, MRN 12345") == []
        assert pii._presidio_signals("second prompt") == []

    warnings = [r for r in caplog.records if "deep PII" in r.getMessage()]
    assert len(warnings) == 1, "said once, not per prompt"
    assert "OSError" in warnings[0].getMessage()
    assert "Can't find model" not in warnings[0].getMessage(), "the exception TEXT leaked"
    assert pii.deep_pii_status() == {"state": "failed_to_load", "reason": "OSError", "errors": 0}


def test_a_missing_extra_is_the_documented_default_and_does_not_warn(fresh, caplog):
    """Not installed is not a failure; the state still says so."""
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        assert pii._presidio_signals("John Smith") == []
    assert not [r for r in caplog.records if "deep PII" in r.getMessage()]
    assert pii.deep_pii_status() == {"state": "not_installed", "reason": "ImportError", "errors": 0}


def test_an_available_layer_reports_available_and_its_signals(fresh, monkeypatch):
    class _Result:
        def __init__(self, kind, score):
            self.entity_type, self.score = kind, score

    class _Engine:
        def analyze(self, text, language):
            return [_Result("PERSON", 0.9), _Result("LOCATION", 0.2)]

    monkeypatch.setitem(sys.modules, "presidio_analyzer", _stub(_Engine))
    assert pii._presidio_signals("John Smith in Boston") == ["presidio:person"]
    assert pii.deep_pii_status() == {"state": "available", "reason": "", "errors": 0}


def test_the_doctor_prints_the_layers_state(fresh, monkeypatch, capsys):
    """The readout an operator opens is where the silence ends."""
    import foxy_audit.cli as cli

    class _NoModel:
        def __init__(self):
            raise OSError("no model")

    monkeypatch.setitem(sys.modules, "presidio_analyzer", _stub(_NoModel))
    cli._deep_pii()
    out = capsys.readouterr().out
    assert "Deep PII detection (presidio) is installed but failed to load (OSError)" in out


def test_a_layer_whose_import_raises_something_other_than_ImportError_is_latched_not_raised(
        fresh, monkeypatch, tmp_path, caplog):
    """🔴 review of f55b642 · the first cut narrowed the import guard to
    ImportError, so an AttributeError / TypeError from a pydantic/spaCy
    mismatch, an OSError from a missing DLL or a numpy ABI ValueError escaped
    through detect_pii -> policy.evaluate -> the customer's decorated call, on
    EVERY prompt — _PRESIDIO stayed None and nothing latched. Reproduced at
    f55b642 with a package whose import raises AttributeError: `policy.evaluate
    hipaa RAISES AttributeError`, twice. The optional layer must never take the
    mandatory one down."""
    from foxy_audit import policy

    (tmp_path / "presidio_analyzer.py").write_text(
        'raise AttributeError("module pydantic has no attribute BaseModel")',
        encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        decision = policy.evaluate("Patient John Smith, SSN 123-45-6789", "hipaa")
        policy.evaluate("second prompt", "hipaa")
    assert "phi.ssn_pattern" in decision.rules, "the regex layer did not run"
    assert pii._PRESIDIO is False, "not latched — every prompt would re-import"
    assert pii.deep_pii_status() == {"state": "failed_to_load", "reason": "AttributeError",
                                     "errors": 0}
    warnings = [r for r in caplog.records if "deep PII" in r.getMessage()]
    assert len(warnings) == 1 and "AttributeError" in warnings[0].getMessage()
    assert "BaseModel" not in warnings[0].getMessage()


def test_one_analyze_failure_is_counted_and_the_next_success_restores_available(
        fresh, monkeypatch, caplog):
    """review of f55b642 · one analyze() exception flipped the state to
    unavailable for good while the engine kept working, and the doctor then
    said "failed to load … regex only" about a layer grading every other
    prompt. A failure is counted and named; the next success recovers."""
    class _Result:
        entity_type, score = "PERSON", 0.9

    calls = []

    class _Flaky:
        def analyze(self, text, language):
            calls.append(text)
            if text == "boom":
                raise RuntimeError("transient")
            return [_Result()]

    monkeypatch.setitem(sys.modules, "presidio_analyzer", _stub(_Flaky))
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        assert pii._presidio_signals("fine") == ["presidio:person"]
        assert pii._presidio_signals("boom") == []
        assert pii.deep_pii_status() == {"state": "degraded", "reason": "RuntimeError", "errors": 1}
        assert pii._presidio_signals("boom") == []          # a second failure: counted, not re-warned
        assert pii._presidio_signals("fine again") == ["presidio:person"]
    assert pii.deep_pii_status() == {"state": "available", "reason": "", "errors": 2}
    assert pii._PRESIDIO is not False, "the engine was latched off by a transient failure"
    assert len([r for r in caplog.records if "deep PII" in r.getMessage()]) == 1


def test_the_doctor_tells_a_degraded_layer_from_one_that_failed_to_load(fresh, monkeypatch, capsys):
    import foxy_audit.cli as cli

    class _Result:
        entity_type, score = "PERSON", 0.9

    class _Flaky:
        def analyze(self, text, language):
            if text == "boom":
                raise RuntimeError("transient")
            return [_Result()]

    monkeypatch.setitem(sys.modules, "presidio_analyzer", _stub(_Flaky))
    pii._presidio_signals("fine")
    pii._presidio_signals("boom")
    cli._deep_pii()
    out = capsys.readouterr().out
    assert "loaded but its last call raised RuntimeError (1 so far)" in out
    assert "failed to load" not in out


def test_an_ImportError_from_inside_presidios_dependencies_is_failed_to_load(
        fresh, monkeypatch, tmp_path, caplog):
    """#7 review 2 · every ImportError read as "extra not installed" (silent),
    but an ImportError raised from INSIDE presidio's dependency tree — a numpy
    ABI, a spaCy binary mismatch — is a broken INSTALLED layer, the silent
    downgrade #7 exists to surface. `exc.name` tells them apart."""
    (tmp_path / "presidio_analyzer.py").write_text(
        "import numpy_abi_that_is_not_there", encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        assert pii._presidio_signals("John Smith") == []
    assert pii.deep_pii_status() == {"state": "failed_to_load",
                                     "reason": "ModuleNotFoundError", "errors": 0}
    assert pii._PRESIDIO is False
    warnings = [r for r in caplog.records if "deep PII" in r.getMessage()]
    assert len(warnings) == 1 and "ModuleNotFoundError" in warnings[0].getMessage()


def test_the_extra_itself_missing_is_still_not_installed_and_silent(fresh, caplog):
    """CONTROL for the split: presidio_analyzer absent is the documented default."""
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        assert pii._presidio_signals("John Smith") == []
    assert pii.deep_pii_status()["state"] == "not_installed"
    assert not [r for r in caplog.records if "deep PII" in r.getMessage()]

