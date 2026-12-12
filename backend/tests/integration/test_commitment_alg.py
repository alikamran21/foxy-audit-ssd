"""#62 · commitment_alg is validated against the set a verifier can recompute.

The field was charset-locked (`^[a-z0-9-]{1,32}$`) and nothing more, so a
client could declare an algorithm that does not exist; the value is hashed into
the chain, so the row would be permanent and uninterpretable. Refused at ingest
now, as an unknown event_metadata key is; the deploy-order rule is the same:
the backend learns a value before any SDK sends it.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from pathlib import Path

import pytest

from app.schemas import COMMITMENT_ALGS


def _event(**overrides):
    h = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
    body = {"prompt_hash": h, "response_hash": h, "token_count": 3, "policy_tag": "t"}
    body.update(overrides)
    return body


def test_an_unknown_commitment_alg_is_refused_and_not_echoed(make_org, client) -> None:
    org = make_org()
    r = client.post("/v1/logs/batch", headers=org["auth"],
                    json=[_event(commitment_alg="md5-imaginary")])
    assert r.status_code == 422, r.text
    assert "md5-imaginary" not in r.text, "the 422 echoed the rejected value"
    assert "commitment_alg" in r.text


@pytest.mark.parametrize("alg", sorted(COMMITMENT_ALGS))
def test_every_known_commitment_alg_is_still_accepted(make_org, client, alg) -> None:
    org = make_org(access="demo")
    r = client.post("/v1/logs/batch", headers=org["auth"], json=[_event(commitment_alg=alg)])
    assert r.status_code == 202, (alg, r.text)


def test_every_algorithm_the_sdk_emits_is_one_the_backend_accepts() -> None:
    """Cross-component, on purpose: the SDK's client.py is the only place a
    commitment_alg is ever chosen, and the backend's set is the only place one
    is ever refused. Read, not restated, so a fourth algorithm shipped in the
    SDK before it is added here fails this guard rather than a customer's
    batch."""
    client_py = (Path(__file__).resolve().parents[3] / "sdk" / "src" / "foxy_audit"
                 / "client.py").read_text(encoding="utf-8")
    # every quoted token on a line that assigns commitment_alg -- covers both
    # the plain assignment and the `"a" if event_salt else "b"` form
    emitted = {tok for line in client_py.splitlines() if "commitment_alg =" in line
               for tok in re.findall(r'"([a-z0-9-]+)"', line)}
    assert {"sha256-legacy", "hmac-sha256", "hmac-sha256-salted"} <= emitted, (
        "the SDK scan is not reading the real choices: %r" % sorted(emitted))
    assert emitted <= COMMITMENT_ALGS, (
        "the SDK emits an algorithm the backend refuses at ingest: %r"
        % sorted(emitted - COMMITMENT_ALGS))
