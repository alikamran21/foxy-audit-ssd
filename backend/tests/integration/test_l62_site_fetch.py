"""L62 · check 15's one network seam, `proof._fetch`, against a local TLS server (Amendment 10, 7).

The server's certificate is made at runtime for `localhost` (no key or certificate is kept in the repo). With the
default context the certificate does not verify, so the check fails with the error's type. With the test's own
certificate trusted, one request reaches the server and the page's 302 is not followed; since rework 1 (Amendment 11,
6) an answer other than 2xx is `not_run` with its status, so the redirect's headers are not judged. In the integration
suite because the hermetic job has no `cryptography`.
"""

from __future__ import annotations

import datetime as dt
import http.server
import ssl
import threading

import pytest

from app import proof
from app.config import get_settings

HEADERS = [("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
           ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
           ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer")]


@pytest.fixture
def tls_server(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(hours=1))
            .not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(302)
            self.send_header("Location", "/elsewhere")
            for k, v in HEADERS:
                self.send_header(k, v)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield {"url": f"https://localhost:{server.server_address[1]}/login", "cafile": str(cert_path), "seen": seen}
    finally:
        server.shutdown()
        server.server_close()


def _check(url):
    return proof.check_site_security(None, get_settings().model_copy(update={"site_check_urls": url}),
                                     dt.datetime.now(dt.timezone.utc))


def test_a_certificate_the_default_context_does_not_trust_fails_the_check(tls_server):
    with pytest.raises(ssl.SSLCertVerificationError):
        proof._fetch(tls_server["url"], 5)
    out = _check(tls_server["url"])
    assert out.result == "fail" and out.evidence["urls"][0]["error"] == "SSLCertVerificationError", out


def test_a_redirect_is_never_followed_and_is_not_run_with_its_status(tls_server, monkeypatch):
    real = ssl.create_default_context
    monkeypatch.setattr(ssl, "create_default_context", lambda *a, **k: real(cafile=tls_server["cafile"]))
    status, headers, not_after = proof._fetch(tls_server["url"], 5)
    assert status == 302 and not_after and dict(headers)["Location"] == "/elsewhere"
    out = _check(tls_server["url"])
    assert out.result == "not_run", out
    (entry,) = out.evidence["urls"]
    assert entry == {"host": "localhost", "path": "/login", "result": "not_run", "error": "status", "status": 302}, entry
    assert tls_server["seen"] == ["/login", "/login"], tls_server["seen"]
