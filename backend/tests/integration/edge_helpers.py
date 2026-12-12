"""L46 · #485 · how the integration tests reach the app: as production does, through uvicorn's own proxy rule.

In production host nginx is the one peer uvicorn trusts (`--forwarded-allow-ips`, the compose network's gateway), and
nginx writes the client's address in X-Forwarded-For; the app reads only what uvicorn resolved
(`ip_allow.client_ip`). Here the TestClient's own peer, `testclient`, stands where nginx stands, so a test that names
a client with the header reaches the app as a request through nginx does. A test about a peer uvicorn does NOT
trust builds its own client (tests/integration/test_l46_backend_ops.py).
"""
from __future__ import annotations

from fastapi.testclient import TestClient
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

#: A TestClient's socket peer, trusted here as the compose network's gateway is in production.
TEST_PEER = "testclient"


def through_edge(app):
    return ProxyHeadersMiddleware(app, trusted_hosts=TEST_PEER)


def edge_client(app, **kwargs) -> TestClient:
    return TestClient(through_edge(app), **kwargs)
