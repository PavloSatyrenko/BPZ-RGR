from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import urllib.parse
from pathlib import Path

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

BASE_URL = os.environ.get("TARGET_URL", "https://127.0.0.1:4000")
ROOT_RGR = Path(__file__).resolve().parent.parent
CERT_PATH = str(ROOT_RGR / "local_infra" / "certs" / "localhost.crt")

def extract_csrf(html: str) -> str:
    m = re.search(r'name="_csrf"\s+value="([^"]+)"', html)
    assert m, "CSRF token input not found in HTML form"
    return m.group(1)

def login_session(username: str = "user1", password: str = "User1_123") -> tuple[requests.Session, str, str]:
    sess = requests.Session()
    sess.verify = CERT_PATH
    r_get = sess.get(f"{BASE_URL}/login", timeout=5)
    assert r_get.status_code == 200
    csrf_token = extract_csrf(r_get.text)
    sid_before = sess.cookies.get("sessionId")
    r_post = sess.post(
        f"{BASE_URL}/login",
        data={"userName": username, "password": password, "_csrf": csrf_token},
        allow_redirects=False,
        timeout=5,
    )
    assert r_post.status_code == 302, f"Login failed with status {r_post.status_code}"
    sid_after = sess.cookies.get("sessionId")
    return sess, sid_before, sid_after

def test_v01_security_headers_present_and_stack_hidden():
    r = requests.get(f"{BASE_URL}/login", verify=CERT_PATH, timeout=5)
    assert r.status_code == 200
    assert "X-Powered-By" not in r.headers
    assert r.headers.get("X-Frame-Options") == "DENY"
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert "default-src 'self'" in r.headers.get("Content-Security-Policy", "")
    assert "max-age=" in r.headers.get("Strict-Transport-Security", "")
    assert "no-store" in r.headers.get("Cache-Control", "").lower()
    assert r.headers.get("Referrer-Policy") == "no-referrer"

def test_v02_session_cookie_hardened_and_regenerated_on_login():
    sess = requests.Session()
    sess.verify = CERT_PATH
    r_login = sess.get(f"{BASE_URL}/login", timeout=5)
    assert "connect.sid" not in r_login.headers.get("Set-Cookie", "")

    csrf_token = extract_csrf(r_login.text)
    sid_before = sess.cookies.get("sessionId")

    r_post = sess.post(
        f"{BASE_URL}/login",
        data={"userName": "user1", "password": "User1_123", "_csrf": csrf_token},
        allow_redirects=False,
        timeout=5,
    )
    assert r_post.status_code == 302
    set_cookie = r_post.headers.get("Set-Cookie", "")
    assert "sessionId=" in set_cookie
    assert "connect.sid" not in set_cookie
    assert "HttpOnly" in set_cookie
    assert "Secure" in set_cookie
    assert "SameSite=Lax" in set_cookie
    assert "Expires=" in set_cookie or "Max-Age=" in set_cookie.lower()

    sid_after = sess.cookies.get("sessionId")
    assert sid_after is not None
    assert sid_after != sid_before

def test_v03_error_handler_hides_internal_details_and_blocks_nosqli():
    sess, _, _ = login_session()
    r = sess.get(f"{BASE_URL}/allocations/2?threshold='", verify=CERT_PATH, timeout=5)
    assert r.status_code == 400
    assert "MongoError" not in r.text
    assert "SyntaxError" not in r.text
    assert "stack" not in r.text.lower()

def test_v04_no_hardcoded_secret_or_livereload_and_strong_tls_cert():
    sess, _, sid_after = login_session()
    raw_sid = urllib.parse.unquote(sid_after or "")
    assert raw_sid.startswith("s:") and "." in raw_sid
    val, sig = raw_sid[2:].rsplit(".", 1)
    old_secret = "session_cookie_secret_key_here"
    forged_sig = base64.b64encode(
        hmac.new(old_secret.encode("utf-8"), val.encode("utf-8"), hashlib.sha256).digest()
    ).decode("ascii").rstrip("=")
    assert not hmac.compare_digest(sig, forged_sig)

    r_dash = sess.get(f"{BASE_URL}/dashboard", timeout=5)
    assert r_dash.status_code == 200
    assert "livereload.js" not in r_dash.text

    assert not (ROOT_RGR / "NodeGoat" / "artifacts" / "cert" / "server.key").exists()
    assert not (ROOT_RGR / "NodeGoat" / "artifacts" / "cert" / "server.crt").exists()
    cert = x509.load_pem_x509_certificate(Path(CERT_PATH).read_bytes())
    pub = cert.public_key()
    assert isinstance(pub, rsa.RSAPublicKey) and pub.key_size >= 2048
    assert cert.signature_hash_algorithm.name == "sha256"

def test_v05a_csrf_blocks_forged_request_and_allows_valid_token():
    sess, _, _ = login_session()
    r_no_csrf = sess.post(
        f"{BASE_URL}/contributions",
        data={"preTax": "5", "afterTax": "5", "roth": "5"},
        timeout=5,
    )
    assert r_no_csrf.status_code == 403

    r_get = sess.get(f"{BASE_URL}/contributions", timeout=5)
    token = extract_csrf(r_get.text)
    r_ok = sess.post(
        f"{BASE_URL}/contributions",
        data={"preTax": "5", "afterTax": "5", "roth": "5", "_csrf": token},
        timeout=5,
    )
    assert r_ok.status_code == 200
    assert "Contributions updated successfully" in r_ok.text

def test_v05b_payload_size_limit_enforced_413():
    sess, _, _ = login_session()
    r_get = sess.get(f"{BASE_URL}/contributions", timeout=5)
    token = extract_csrf(r_get.text)
    r_large = sess.post(
        f"{BASE_URL}/contributions",
        json={"preTax": "1", "afterTax": "1", "roth": "1", "padding": "A" * (50 * 1024)},
        headers={"x-csrf-token": token},
        timeout=5,
    )
    assert r_large.status_code == 413

def test_v06_benefits_requires_admin_role():
    user_sess, _, _ = login_session("user1", "User1_123")
    r_user_get = user_sess.get(f"{BASE_URL}/benefits", timeout=5)
    assert r_user_get.status_code == 403

    r_user_post = user_sess.post(
        f"{BASE_URL}/benefits",
        data={"userId": "3", "benefitStartDate": "2035-01-01"},
        timeout=5,
    )
    assert r_user_post.status_code == 403

    admin_sess, _, _ = login_session("admin", "Admin_123")
    r_admin_get = admin_sess.get(f"{BASE_URL}/benefits", timeout=5)
    assert r_admin_get.status_code == 200
    assert "John" in r_admin_get.text

def test_v07_eval_removed_and_swig_autoescape_enabled():
    sess, _, _ = login_session()
    r_get = sess.get(f"{BASE_URL}/contributions", timeout=5)
    token = extract_csrf(r_get.text)

    r_eval = sess.post(
        f"{BASE_URL}/contributions",
        data={"preTax": "2+3", "afterTax": "4", "roth": "1", "_csrf": token},
        timeout=5,
    )
    assert r_eval.status_code == 200
    assert "Invalid contribution percentages" in r_eval.text

    s2 = requests.Session()
    s2.verify = CERT_PATH
    r_login_page = s2.get(f"{BASE_URL}/login", timeout=5)
    t2 = extract_csrf(r_login_page.text)
    r_xss = s2.post(
        f"{BASE_URL}/login",
        data={"userName": "nonexistent_<b>test</b>", "password": "x", "_csrf": t2},
        timeout=5,
    )
    assert "nonexistent_<b>test</b>" not in r_xss.text
    assert "&lt;b&gt;test&lt;/b&gt;" in r_xss.text

def test_v05c_login_rate_limiting_returns_429():
    s = requests.Session()
    s.verify = CERT_PATH
    r_get = s.get(f"{BASE_URL}/login", timeout=5)
    token = extract_csrf(r_get.text)
    statuses = []
    for i in range(12):
        r = s.post(
            f"{BASE_URL}/login",
            data={"userName": "user1", "password": f"Bad_{i}", "_csrf": token},
            timeout=5,
        )
        statuses.append(r.status_code)
    assert 429 in statuses, f"Expected 429 in {statuses}"
