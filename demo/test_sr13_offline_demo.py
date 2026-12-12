"""Cutover-security SR13 · Foxy's own offline demo passes the verifier it ships with.

`demo/offline_demo.py` builds an anchor block with chain, status, root_hash and last_seq, and no transaction, block or
contract (it has none). Rework 2's SR9 required all six anchor keys, so the verifier refused that block, the demo
printed `[FAIL] chain verified: 0 rows`, and CI's "Offline judge demo" step (`python demo/offline_demo.py`) failed.
Run as a process, as CI runs it.
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys

_REPO = pathlib.Path(__file__).resolve().parents[1]


def test_the_offline_demo_exits_0_with_its_four_pass_lines():
    proc = subprocess.run([sys.executable, str(_REPO / "demo" / "offline_demo.py")], cwd=_REPO,
                          capture_output=True, env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    out = proc.stdout.decode("utf-8", "replace")
    assert proc.returncode == 0, out + proc.stderr.decode("utf-8", "replace")
    verdicts = [line for line in out.splitlines() if line.startswith("[")]
    assert len(verdicts) == 4 and all(line.startswith("[PASS] ") for line in verdicts), out
    assert any("chain verified:" in line and not line.endswith(" 0 rows") for line in verdicts), out
