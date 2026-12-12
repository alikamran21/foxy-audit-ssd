"""#459 · the record `foxy doctor` sends is one the backend's batch endpoint accepts.

`foxy doctor` posted `"policy_tag": "foxy-doctor"` to `POST /v1/logs/batch`, which validates `List[LogIngest]`, and
`LogIngest.policy_tag` is `^[a-z0-9_]{1,32}$`. Every real workspace answered 422, doctor exited 1, and Steps 6 and
7 of the manual's "Your first 10 minutes" could never pass. The SDK's own doctor tests missed it because their stub
backend accepts any body (`sdk/tests/test_doctor_end_to_end.py`): a check that shares no code with the thing it
checks cannot catch the two disagreeing.

So this test sets the two real sides against each other. A child Python runs the real `foxy doctor` from the SDK
source (by path, nothing installed), with `requests.post` replaced so the batch is captured and never sent. The
records it would have sent are then validated here against the backend's own `LogIngest`, the model the batch route
declares, and the route is read to make sure it still declares it.

Hermetic: the post never leaves the child, there is no database, and the child's home is a temporary directory, so
no real spool is read or written.
"""
from __future__ import annotations

import ast
import json
import os
import pathlib
import subprocess
import sys

import pytest
from pydantic import TypeAdapter, ValidationError

from app.schemas import LogIngest

_REPO = pathlib.Path(__file__).resolve().parents[2]
_SDK_SRC = _REPO / "sdk" / "src"
_ROUTER = _REPO / "backend" / "app" / "routers" / "logs.py"

#: The child: the real CLI, one patched function. The batch is kept, not sent; the patched post then raises a
#: RequestException, which doctor answers as "Backend unreachable" and exit 1, so nothing after it runs.
_CAPTURE = r'''
import json
import requests
from foxy_audit import cli

posts = []

class _Captured(requests.RequestException):
    pass

def _post(url, *args, json=None, **kwargs):
    posts.append({"url": url, "json": json})
    raise _Captured("captured by the test, not sent")

requests.post = _post
code = cli.main(["doctor", "--api-key", "doctor-test-key", "--backend", "https://backend.invalid"])
print("CAPTURED " + json.dumps({"code": code, "posts": posts}))
'''


def _doctor_posts(home: pathlib.Path) -> list[dict]:
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith("FOXY_")
           and k.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")}
    env["PYTHONPATH"] = os.pathsep.join(p for p in (str(_SDK_SRC), env.get("PYTHONPATH", "")) if p)
    env.update(HOME=str(home), USERPROFILE=str(home), PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1")
    run = subprocess.run([sys.executable, "-c", _CAPTURE], cwd=home, env=env, capture_output=True,
                         text=True, encoding="utf-8", errors="replace", timeout=120)
    line = next((ln for ln in run.stdout.splitlines() if ln.startswith("CAPTURED ")), None)
    assert line, f"the doctor run printed no capture:\nstdout:\n{run.stdout[-2000:]}\nstderr:\n{run.stderr[-2000:]}"
    return json.loads(line[len("CAPTURED "):])["posts"]


def test_the_record_foxy_doctor_sends_is_one_log_ingest_accepts(tmp_path):
    posts = _doctor_posts(tmp_path)
    batches = [p for p in posts if p["url"].endswith("/v1/logs/batch")]
    assert len(batches) == 1, f"doctor posted {[p['url'] for p in posts]}; expected one batch"
    records = batches[0]["json"]
    assert isinstance(records, list) and records, f"doctor's batch is {records!r}"
    try:
        TypeAdapter(list[LogIngest]).validate_python(records)
    except ValidationError as exc:
        pytest.fail(f"the backend would refuse the record foxy doctor sends (422), so doctor fails on every real "
                    f"workspace (#459):\n{exc}\nthe record: {records}")


def test_the_batch_route_still_validates_with_log_ingest():
    """What makes the test above the backend's answer: the route that doctor posts to declares List[LogIngest]."""
    tree = ast.parse(_ROUTER.read_text(encoding="utf-8"))
    routes = [fn for fn in ast.walk(tree) if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
              for d in fn.decorator_list
              if isinstance(d, ast.Call) and ast.unparse(d.func) == "router.post"
              and d.args and isinstance(d.args[0], ast.Constant) and d.args[0].value == "/v1/logs/batch"]
    assert len(routes) == 1, "routers/logs.py no longer has one POST /v1/logs/batch route"
    params = {a.arg: ast.unparse(a.annotation) for a in routes[0].args.args if a.annotation is not None}
    assert params.get("payload") in ("List[LogIngest]", "list[LogIngest]"), (
        f"POST /v1/logs/batch validates {params.get('payload')!r}, not List[LogIngest]; re-aim this test")


def test_the_tag_doctor_used_to_send_is_the_one_the_backend_refuses():
    """The control: the validation above is sharp enough to see #459. The hyphen is refused; the underscore is not."""
    record = {"prompt_hash": "0" * 64, "response_hash": "0" * 64, "token_count": 1}
    with pytest.raises(ValidationError):
        LogIngest.model_validate({**record, "policy_tag": "foxy-doctor"})
    LogIngest.model_validate({**record, "policy_tag": "foxy_doctor"})
