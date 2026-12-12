"""Guards for ``foxy_testbed``, deliberately OUTSIDE ``sdk/tests``.

``pytest sdk/tests -q`` is a CI step with a pinned baseline, and the testbed is
a separate package with a separate gate (``pytest sdk/tests_testbed -q``). Adding
files to ``sdk/tests`` would move that baseline for reasons that have nothing to
do with the SDK, so these live beside it rather than inside it.

The ``sys.path`` insert mirrors ``sdk/conftest.py``: an editable install of
another checkout can put a different ``.../sdk/src`` on the path, and these
guards must exercise THIS worktree's source. It is repeated rather than relied
upon because conftest collection depends on where pytest was invoked from, and a
guard suite that silently tests a stale copy is worse than none.
"""

from __future__ import annotations

import os
import sys
import tempfile

import pytest

_SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

# ⚠ PROCESS-WIDE, AT IMPORT — the per-test pin in the fixture below is restored
# at every test boundary, and that is exactly when ``rollback_dispatcher_paths``
# leaves the shared dispatcher with NO paths, so its delivery thread (and the
# ``atexit`` drain) fell through ``{None}`` → ``default_path()`` → the
# developer's real ``~/.foxy-audit/spool.sqlite3`` (#241 round 2; 45056 bytes
# in an empty home after one run at ``6c96ab2``). Repeated from
# ``sdk/conftest.py`` for the reason given in this module's docstring; the
# later import wins and both values are disposable.
os.environ["FOXY_SPOOL_PATH"] = os.path.join(
    tempfile.mkdtemp(prefix="foxy-audit-testbed-"), "default-spool-do-not-reuse.sqlite3")


#: Where a keyed client in this suite delivers to: a port nothing serves, so a
#: POST is refused on the spot. ``sdk/tests`` uses the same address for the same
#: reason (``DEAD_ENDPOINT``).
DEAD_ENDPOINT = "http://127.0.0.1:9"


@pytest.fixture(autouse=True)
def _isolate_the_spool(tmp_path, monkeypatch):
    """Keep these guards out of the developer's real ``~/.foxy-audit`` spool,
    off the developer's real backend, and out of the shared dispatcher.

    The testbed builds its client with ``api_key=""`` so nothing should ever be
    spooled — but "should" is what this fixture is insurance against, and a test
    that can write to a developer's home directory is a test their home
    directory can decide the result of.

    ⚠ THIS FIXTURE SHARES ITS NAME WITH ``sdk/conftest.py``'s, AND A SAME-NAMED
    AUTOUSE FIXTURE IN A NEARER CONFTEST REPLACES THE OUTER ONE — IT DOES NOT
    STACK. Under ``pytest sdk/tests_testbed`` the rootdir is ``sdk/``, so the
    SDK's conftest IS collected, and for weeks it looked as though its
    protections applied here. They did not: this file's one-line fixture won by
    name, and the two things the SDK's version had learned were silently gone
    (#241). Measured at ``86a53ed`` with a counting sink on the default port:

        482 passed · POSTs received on 127.0.0.1:8000: 22
        DISPATCHER PATHS at session end: 24

    **The endpoint.** ``_keyed()`` (``test_evidence.py``, ``test_verify_surfaces.py``)
    builds a client with a key and no endpoint, so it resolved to
    ``config.DEFAULT_ENDPOINT`` — ``http://127.0.0.1:8000``, which is exactly
    where ``backend/docker compose`` serves. A developer running this suite
    with their local stack up wrote synthetic events into a real hash chain.
    ``FOXY_BACKEND_URL`` is the lever ``config.resolve`` reads and
    ``org_policy.register`` follows; pinned here it governs the POST and the
    policy GET alike. A test that starts its own server sets the endpoint
    itself, and a ``monkeypatch`` in a test body runs after this one.

    **The dispatcher.** Every keyed ``FoxyClient`` that resumes adds its spool
    path to the module-level ``dispatch._DISPATCHER._paths`` and nothing ever
    removes it, so each later flush re-opened SQLite on every tmp path the
    session had finished with. The pair below is the SDK conftest's, repeated
    rather than imported: this file already states that it does not rely on
    the outer conftest being collected, and ``import conftest`` is decided by
    ``sys.path`` with two files answering to the name.
    """
    monkeypatch.setenv("FOXY_SPOOL_PATH",
                       # Not "spool.sqlite3": that is the name tests give the spools they
                       # build by hand, and the SDK's `{None}` fallback flushes the default
                       # spool from any dispatcher with no registered paths — #336, #338.
                       str(tmp_path / "default-spool-do-not-reuse.sqlite3"))
    monkeypatch.setenv("FOXY_BACKEND_URL", DEAD_ENDPOINT)
    before = snapshot_dispatcher_paths()
    yield
    rollback_dispatcher_paths(before)


def snapshot_dispatcher_paths() -> set:
    from foxy_audit import dispatch
    return set(dispatch._DISPATCHER._paths)


def rollback_dispatcher_paths(before: set) -> None:
    """Drop any spool path added since ``before``. A named pair rather than two
    lines inside the fixture so the rollback can be asserted directly — a test
    cannot observe its own teardown."""
    from foxy_audit import dispatch
    dispatch._DISPATCHER._paths.intersection_update(before)
