"""L48 · the KEK rotation's two hermetic facts: how a key is named, and which columns the rewrap walks.

* `crypto_secrets.key_ids()` names each configured key, in list order, by the first 16 hex characters of sha256
  over its text: the recipe of the facts card's value-only prefix and of `deploy/kek_rotate.sh`'s own ids, so the
  script can tell which keys a container holds without reading one.
* `rewrap_secrets.COLUMNS` lists every `*_enc` column the models declare, each once, from its own table. A sixth
  column added later and missing here would never be rewrapped, and retiring the old key would make it unreadable.

No database and no `cryptography`, which CI's hermetic job does not install: what needs a real Fernet key,
`under_primary` and `rewrap_secret`, is proven in `integration/test_kek_rewrap.py`. Keys are made at run time;
none is written here.
"""
from __future__ import annotations

import base64
import hashlib
import os

from app import crypto_secrets, rewrap_secrets
from app.config import get_settings
from app.models import Base


def _key() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")


def _recipe(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def test_key_ids_name_each_key_in_list_order_by_the_value_only_recipe(monkeypatch):
    a, b, c = _key(), _key(), _key()
    monkeypatch.setattr(get_settings(), "provider_key_encryption_key", f" {b} , {a},{c} ")
    ids = crypto_secrets.key_ids()
    assert ids == [_recipe(b), _recipe(a), _recipe(c)]
    assert all(len(i) == 16 and int(i, 16) >= 0 for i in ids)
    for key in (a, b, c):
        assert all(key not in i and i not in key for i in ids), "an id is a piece of the key"


def test_key_ids_are_empty_when_unset(monkeypatch):
    for blank in ("", "  ", " , "):
        monkeypatch.setattr(get_settings(), "provider_key_encryption_key", blank)
        assert crypto_secrets.key_ids() == []


def _model_enc_columns() -> set[tuple[str, str]]:
    return {(table.name, col.name) for table in Base.metadata.tables.values()
            for col in table.columns if col.name.endswith("_enc")}


def test_the_rewrap_walks_every_kek_column_the_models_declare():
    listed = [(c.table, c.enc.key) for c in rewrap_secrets.COLUMNS]
    assert len(listed) == len(set(listed)), f"a column is listed twice: {listed}"
    declared = _model_enc_columns()
    assert len(declared) >= 5, f"the model walk found only {sorted(declared)}: it is blind"
    missing = sorted(declared - set(listed))
    assert not missing, f"under the KEK but never rewrapped, so unreadable after the old key retires: {missing}"
    stale = sorted(set(listed) - declared)
    assert not stale, f"rewrap_secrets.COLUMNS names columns the models do not declare: {stale}"


def test_each_listed_column_belongs_to_its_table_and_scopes_by_its_workspace():
    for c in rewrap_secrets.COLUMNS:
        model = c.enc.class_
        assert model.__tablename__ == c.table, c.name
        assert c.row_id.class_ is model and c.org_id.class_ is model, c.name
        assert c.org_id.key == "org_id", f"{c.name} is scoped by {c.org_id.key}"
        assert [col.name for col in model.__table__.primary_key.columns] == [c.row_id.key], c.name


def test_each_column_binds_the_label_its_writer_and_reader_use():
    labels = {c.enc.key: c.label("00000000-0000-0000-0000-000000000001") for c in rewrap_secrets.COLUMNS}
    assert labels == {"gemini_key_enc": "gemini", "openai_key_enc": "openai", "qwen_key_enc": "qwen",
                      "client_secret_key_enc": "sso",
                      "signing_key_enc": "webhook:00000000-0000-0000-0000-000000000001"}
