from __future__ import annotations

import json
import os
import re
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

TARGET_ROOT = Path(__file__).resolve().parent.parent / "NodeGoat"

SKIP_DIRS = {"node_modules", ".git", "vendor"}

SECRET_PATTERNS = [
    ("SEC-001", "HIGH", "CWE-321", "Hardcoded Private Key (PEM)", re.compile(r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----")),
    ("SEC-002", "HIGH", "CWE-798", "Hardcoded Session/Cookie Secret", re.compile(r"""cookieSecret\s*:\s*['"][^'"]+['"]""")),
    ("SEC-003", "HIGH", "CWE-321", "Hardcoded Symmetric Encryption Key", re.compile(r"""cryptoKey\s*:\s*['"][^'"]+['"]""")),
    ("SEC-004", "MEDIUM", "CWE-798", "Hardcoded Tool API Key", re.compile(r"""zapApiKey\s*:\s*['"][^'"]+['"]""")),
    ("SEC-005", "HIGH", "CWE-259", "Hardcoded Default Account Password", re.compile(r"""["']?password["']?\s*:\s*["'](Admin_123|User1_123|User2_123|[^'"]{4,})["']""")),
]

CONFIG_SAST_PATTERNS = [
    ("CFG-001", "HIGH", "CWE-693", "Helmet / X-Powered-By protection commented out", re.compile(r"//\s*app\.disable\([\"']x-powered-by[\"']\)|//\s*const\s+helmet\s*=")),
    ("CFG-002", "HIGH", "CWE-614", "Session cookie security attributes commented out", re.compile(r"//\s*httpOnly:\s*true|//\s*secure:\s*true")),
    ("CFG-003", "HIGH", "CWE-352", "CSRF middleware protection commented out", re.compile(r"//\s*app\.use\(csrf\(\)\)|//\s*const\s+csrf\s*=")),
    ("CFG-004", "MEDIUM", "CWE-79", "Swig template autoescape explicitly disabled", re.compile(r"autoescape\s*:\s*false")),
    ("CFG-005", "HIGH", "CWE-209", "Detailed error object passed directly to error view", re.compile(r"res\.render\(\s*[\"']error-template[\"']\s*,\s*\{\s*error:\s*err")),
    ("CFG-006", "HIGH", "CWE-319", "Plain HTTP server started instead of HTTPS", re.compile(r"http\.createServer\(app\)\.listen")),
    ("CFG-007", "MEDIUM", "CWE-770", "bodyParser configured without payload size limit", re.compile(r"bodyParser\.(json|urlencoded)\(\s*(?:\{|\))")),
    ("CFG-008", "HIGH", "CWE-95", "Dynamic code evaluation via eval()", re.compile(r"\beval\s*\(")),
    ("CFG-009", "HIGH", "CWE-943", "MongoDB $where operator with template string", re.compile(r"\$where\s*:\s*`")),
    ("CFG-010", "HIGH", "CWE-862", "Admin middleware commented out on /benefits route", re.compile(r"//.*isAdmin.*benefits|app\.(get|post)\([\"']/benefits[\"'],\s*isLoggedIn,\s*benefitsHandler")),
    ("CFG-011", "HIGH", "CWE-256", "Plaintext password comparison (===)", re.compile(r"return\s+fromDB\s*===\s*fromUser")),
    ("CFG-012", "MEDIUM", "CWE-200", "Full config object (with secrets) dumped to stdout", re.compile(r"console\.log\(util\.inspect\(config")),
    ("CFG-013", "MEDIUM", "CWE-1188", "Empty NODE_ENV in docker-compose.yml", re.compile(r"^\s*NODE_ENV:\s*$", re.MULTILINE)),
    ("CFG-014", "MEDIUM", "CWE-250", "EOL Node base image or commented chmod hardening in Dockerfile", re.compile(r"FROM\s+node:12-alpine|#RUN\s+chown\s+-R")),
]

def scan_files():
    secrets_findings = []
    config_findings = []

    for root, dirs, files in os.walk(TARGET_ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            fpath = Path(root) / fname
            rel = fpath.relative_to(TARGET_ROOT).as_posix()

            if fname.endswith(".crt") or fname.endswith(".pem"):
                try:
                    cert = x509.load_pem_x509_certificate(fpath.read_bytes())
                    pub = cert.public_key()
                    key_size = pub.key_size if isinstance(pub, rsa.RSAPublicKey) else None
                    algo = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "unknown"
                    secrets_findings.append({
                        "rule_id": "CERT-001",
                        "severity": "HIGH",
                        "cwe": "CWE-298 / CWE-326",
                        "file": rel,
                        "line": 1,
                        "title": f"Weak/Expired X.509 Certificate (RSA-{key_size}, sig={algo}, validTo={cert.not_valid_after_utc.date()})",
                        "snippet": f"Subject={cert.subject.rfc4514_string()}, Valid={cert.not_valid_before_utc.date()}..{cert.not_valid_after_utc.date()}"
                    })
                except Exception:
                    pass

            if fpath.suffix.lower() not in {".js", ".json", ".yml", ".yaml", ".html", ".key", ""} and fname != "Dockerfile":
                continue

            try:
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue

            lines = text.splitlines()
            for rule_id, sev, cwe, title, pat in SECRET_PATTERNS:
                for m in pat.finditer(text):
                    line_no = text[:m.start()].count("\n") + 1
                    snippet = lines[line_no - 1].strip()[:120] if line_no <= len(lines) else ""
                    secrets_findings.append({
                        "rule_id": rule_id,
                        "severity": sev,
                        "cwe": cwe,
                        "file": rel,
                        "line": line_no,
                        "title": title,
                        "snippet": snippet
                    })

            for rule_id, sev, cwe, title, pat in CONFIG_SAST_PATTERNS:
                for m in pat.finditer(text):
                    line_no = text[:m.start()].count("\n") + 1
                    snippet = lines[line_no - 1].strip()[:120] if line_no <= len(lines) else ""
                    config_findings.append({
                        "rule_id": rule_id,
                        "severity": sev,
                        "cwe": cwe,
                        "file": rel,
                        "line": line_no,
                        "title": title,
                        "snippet": snippet
                    })

    return {"secrets": secrets_findings, "config_sast": config_findings}

if __name__ == "__main__":
    import sys
    out_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "scan_custom_before.json"
    res = scan_files()
    out_path.write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Secrets findings: {len(res['secrets'])}, Config/SAST findings: {len(res['config_sast'])}")
