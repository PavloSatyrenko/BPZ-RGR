from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import urllib.parse
from pathlib import Path

import requests
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

BASE_URL = os.environ.get("TARGET_URL", "https://127.0.0.1:4000")
ROOT_RGR = Path(__file__).resolve().parent.parent
CERT_PATH = str(ROOT_RGR / "local_infra" / "certs" / "localhost.crt")

def extract_csrf(html: str) -> str:
    m = re.search(r'name="_csrf"\s+value="([^"]+)"', html)
    assert m, "CSRF token not found"
    return m.group(1)

def main():
    results = {}

    r_home = requests.get(f"{BASE_URL}/login", verify=CERT_PATH, timeout=5)
    sec_headers = [
        "X-Powered-By",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "Cache-Control",
        "Referrer-Policy",
    ]
    results["V-01"] = {
        "status_code": r_home.status_code,
        "headers": {h: r_home.headers.get(h) for h in sec_headers},
        "fixed": (
            r_home.headers.get("X-Powered-By") is None
            and r_home.headers.get("X-Frame-Options") == "DENY"
            and r_home.headers.get("X-Content-Type-Options") == "nosniff"
            and "default-src 'self'" in r_home.headers.get("Content-Security-Policy", "")
            and "max-age=" in r_home.headers.get("Strict-Transport-Security", "")
        ),
    }

    sess = requests.Session()
    sess.verify = CERT_PATH
    r_login_get = sess.get(f"{BASE_URL}/login", timeout=5)
    csrf_tok = extract_csrf(r_login_get.text)
    sid_before = sess.cookies.get("sessionId")
    r_login_post = sess.post(
        f"{BASE_URL}/login",
        data={"userName": "user1", "password": "User1_123", "_csrf": csrf_tok},
        allow_redirects=False,
        timeout=5,
    )
    set_cookie_after = r_login_post.headers.get("Set-Cookie", "")
    sid_after = sess.cookies.get("sessionId")
    results["V-02"] = {
        "set_cookie_before_login": r_login_get.headers.get("Set-Cookie", ""),
        "set_cookie_after_login": set_cookie_after,
        "sid_before_login": sid_before,
        "sid_after_login": sid_after,
        "sid_regenerated": sid_after is not None and sid_after != sid_before,
        "fixed": (
            "sessionId=" in set_cookie_after
            and "HttpOnly" in set_cookie_after
            and "Secure" in set_cookie_after
            and "SameSite=Lax" in set_cookie_after
            and sid_after != sid_before
        ),
    }

    r_err = sess.get(f"{BASE_URL}/allocations/2?threshold='", timeout=5)
    results["V-03"] = {
        "status_code": r_err.status_code,
        "body_excerpt": r_err.text[:400],
        "fixed": r_err.status_code == 400 and "MongoError" not in r_err.text,
    }

    raw_sid = urllib.parse.unquote(sid_after or "")
    val, sig = raw_sid[2:].rsplit(".", 1)
    old_secret = "session_cookie_secret_key_here"
    forged_sig = base64.b64encode(
        hmac.new(old_secret.encode("utf-8"), val.encode("utf-8"), hashlib.sha256).digest()
    ).decode("ascii").rstrip("=")
    r_dash = sess.get(f"{BASE_URL}/dashboard", timeout=5)
    cert = x509.load_pem_x509_certificate(Path(CERT_PATH).read_bytes())
    pub = cert.public_key()
    results["V-04"] = {
        "old_default_secret_matches": hmac.compare_digest(sig, forged_sig),
        "livereload_in_response": "livereload.js" in r_dash.text,
        "cert_key_bits": pub.key_size if isinstance(pub, rsa.RSAPublicKey) else None,
        "cert_sig_algo": cert.signature_hash_algorithm.name,
        "cert_valid_to": str(cert.not_valid_after_utc.date()),
        "fixed": (
            not hmac.compare_digest(sig, forged_sig)
            and "livereload.js" not in r_dash.text
            and pub.key_size >= 2048
        ),
    }

    r_csrf = sess.post(f"{BASE_URL}/contributions", data={"preTax": "5", "afterTax": "5", "roth": "5"}, timeout=5)
    r_contrib_get = sess.get(f"{BASE_URL}/contributions", timeout=5)
    c_tok = extract_csrf(r_contrib_get.text)
    r_large = sess.post(
        f"{BASE_URL}/contributions",
        json={"preTax": "1", "afterTax": "1", "roth": "1", "padding": "A" * (50 * 1024)},
        headers={"x-csrf-token": c_tok},
        timeout=5,
    )
    statuses = []
    s_rl = requests.Session()
    s_rl.verify = CERT_PATH
    rl_tok = extract_csrf(s_rl.get(f"{BASE_URL}/login", timeout=5).text)
    for i in range(12):
        rl = s_rl.post(f"{BASE_URL}/login", data={"userName": "user1", "password": f"Bad_{i}", "_csrf": rl_tok}, timeout=5)
        statuses.append(rl.status_code)

    results["V-05"] = {
        "csrf_missing_status": r_csrf.status_code,
        "payload_50kb_status": r_large.status_code,
        "login_12_attempts_statuses": statuses,
        "fixed": r_csrf.status_code == 403 and r_large.status_code == 413 and 429 in statuses,
    }

    r_ben = sess.get(f"{BASE_URL}/benefits", timeout=5)
    results["V-06"] = {
        "user1_get_benefits_status": r_ben.status_code,
        "fixed": r_ben.status_code == 403,
    }

    r_eval = sess.post(
        f"{BASE_URL}/contributions",
        data={"preTax": "2+3", "afterTax": "4", "roth": "1", "_csrf": c_tok},
        timeout=5,
    )
    results["V-07"] = {
        "eval_2_plus_3_status": r_eval.status_code,
        "eval_rejected": "Invalid contribution percentages" in r_eval.text,
        "fixed": "Invalid contribution percentages" in r_eval.text,
    }

    (ROOT_RGR / "evidence_after.json").write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    for vid, info in results.items():
        print(f"{vid}: fixed={info['fixed']}")

if __name__ == "__main__":
    main()
