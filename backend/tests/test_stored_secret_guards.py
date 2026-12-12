"""#419 (IR-7) · who may READ a stored SSO or webhook secret. Hermetic: `ast` only.

The OIDC client secret and the webhook signing keys are under the KEK envelope.
Each has ONE way in — a reader helper that decrypts the ciphertext and fails
closed. #423 · 0094 dropped the legacy plaintext columns and the command that
emptied them; their names stay in the watch list, so a plaintext path that comes
back is caught here too. Any read of these attributes outside the helpers is
refused.

Exempt: the model definitions (assignments, not attribute reads), the migrations
(outside `backend/app`), writes (a Store is how the writers NULL the plaintext),
and the admin's SUBMITTED secret, `body.client_secret`, in the configure route.
"""

from __future__ import annotations

import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "app"

_STORED = {"client_secret", "secret", "client_secret_key_enc", "signing_key_enc"}

#: The only functions that may read a stored secret: one reader per table, and the
#: presence check the settings page needs. L48 · and the KEK rotation's column list
#: (`rewrap_secrets.COLUMNS`, module level), which hands each ciphertext only to
#: `crypto_secrets` to classify and re-encrypt it.
_READERS = {("routers/sso.py", "sso_client_secret"), ("routers/sso.py", "sso_has_secret"),
            ("webhook_delivery.py", "webhook_signing_key"), ("rewrap_secrets.py", "<module>")}

#: What the admin typed into the configure form — a request body, not a stored row.
_SUBMITTED = {("routers/sso.py", "put_connection", "body")}


def _reads():
    """Yield (module, function, object name or None, attribute, line) for every
    Load of one of the stored-secret attributes in backend/app."""
    for path in sorted(APP.rglob("*.py")):
        where = path.relative_to(APP).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))

        def visit(node, function):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                function = node.name
            if isinstance(node, ast.Attribute) and node.attr in _STORED \
                    and isinstance(node.ctx, ast.Load):
                owner = node.value.id if isinstance(node.value, ast.Name) else None
                yield where, function, owner, node.attr, node.lineno
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                    and node.func.id == "getattr" and len(node.args) >= 2 \
                    and isinstance(node.args[1], ast.Constant) and node.args[1].value in _STORED:
                owner = node.args[0].id if isinstance(node.args[0], ast.Name) else None
                yield where, function, owner, node.args[1].value, node.lineno
            for child in ast.iter_child_nodes(node):
                yield from visit(child, function)

        yield from visit(tree, "<module>")


def test_only_the_helpers_read_a_stored_secret():
    strays, helper_reads = [], set()
    for where, function, owner, attr, line in _reads():
        if (where, function) in _READERS:
            helper_reads.add((where, function))
            continue
        if (where, function, owner) in _SUBMITTED and attr == "client_secret":
            continue
        strays.append(f"{where}:{line} {function}() reads .{attr}")
    assert strays == [], (
        "a stored SSO or webhook secret is read outside its helper — go through "
        f"sso_client_secret / webhook_signing_key: {strays}")
    # The floor: every helper was found reading, or the scan is blind.
    assert helper_reads == _READERS, sorted(_READERS - helper_reads)


def test_no_writer_sets_a_dropped_plaintext_column():
    """#423 · 0094 dropped `sso_connections.client_secret` and `webhook_subscriptions.secret`. A write to either
    name is no longer a clear: on an ORM row it sets a plain Python attribute and persists nothing, which reads as a
    live column to anyone after."""
    stores = []
    for path in sorted(APP.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in ("client_secret", "secret") \
                    and isinstance(node.ctx, ast.Store):
                stores.append(f"{path.relative_to(APP).as_posix()}:{node.lineno} sets .{node.attr}")
    assert stores == [], stores


def test_no_code_reads_a_dropped_plaintext_column():
    """#423 · 0094 dropped the plaintext columns, so a reader's fallback to one (`conn.client_secret`, `sub.secret`)
    is an AttributeError waiting for the row that has no ciphertext, and short-circuited behind `or` no test sees it.
    Only the admin's submitted form (`body.client_secret`, a request body) may carry the name; found by L22's
    falsification, where restoring `sso_has_secret`'s fallback passed every behaviour test."""
    reads = [f"{where}:{line} {function}() reads {owner}.{attr}" for where, function, owner, attr, line in _reads()
             if attr in ("client_secret", "secret") and (where, function, owner) not in _SUBMITTED]
    assert reads == [], reads

