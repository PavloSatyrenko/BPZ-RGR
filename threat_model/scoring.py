"""Compute CVSS v3.1 base scores for all NodeGoat threats and confirmed vulnerabilities."""
from cvss import base_score, severity_label

threats = {
    "T-01": ("Spoofing", "Підробка підписаного cookie connect.sid через відомий cookieSecret", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "T-02": ("Spoofing", "Фіксація сесії через відсутність session.regenerate() та незахищені cookie", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N"),
    "T-03": ("Information Disclosure", "Перехоплення трафіку та облікових даних через HTTP без TLS/HSTS", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "T-04": ("Information Disclosure", "Витік деталей MongoDB/стеку у HTTP 500 та секретів у stdout", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"),
    "T-05": ("Information Disclosure", "Відсутність X-Frame-Options/CSP (клікджекінг) і розкриття X-Powered-By", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"),
    "T-06": ("Tampering", "CSRF-атака на зміну відрахувань/пільг через відключений csurf", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N"),
    "T-07": ("Tampering", "XSS через Swig autoescape:false та ін'єкцію liveReload-скриптів", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    "T-08": ("Elevation of Privilege", "Доступ неадміністратора до /benefits через вимкнений isAdmin", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    "T-09": ("Elevation of Privilege", "Виконання коду на сервері через eval() у /contributions", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    "T-10": ("Elevation of Privilege", "NoSQL-ін'єкція через $where у /allocations", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:H"),
    "T-11": ("Denial of Service", "Вичерпання ресурсів через відсутність rate-limit, ReDoS та лімітів bodyParser", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
    "T-12": ("Repudiation", "Відсутність захищеного журналу аудиту змін пільг і дій входу", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N"),
    "T-13": ("Tampering", "Незахищена БД MongoDB без автентифікації та відкритий порт 4000 у Docker", "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "T-14": ("Information Disclosure", "Зберігання паролів у відкритому тексті в MongoDB та db-reset.js", "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N"),
}

print("=== THREAT SCORES ===")
for tid, (cat, desc, vec) in threats.items():
    s = base_score(vec)
    print(f"{tid} | {cat:22s} | {s:4.1f} ({severity_label(s):9s}) | {vec}")

vulns = {
    "V-01": ("CWE-693 / CWE-200 / CWE-1021", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"),
    "V-02": ("CWE-614 / CWE-384 / CWE-613", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N"),
    "V-03": ("CWE-209 / CWE-532 / CWE-755", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"),
    "V-04": ("CWE-798 / CWE-321 / CWE-319 / CWE-298", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "V-05": ("CWE-352 / CWE-770 / CWE-307", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N"),
    "V-06": ("CWE-862 / CWE-250 / CWE-1188", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    "V-07": ("CWE-79 / CWE-95", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
}
print("\n=== CONFIRMED VULN SCORES ===")
for vid, (cwe, vec) in vulns.items():
    s = base_score(vec)
    print(f"{vid} | {cwe:30s} | {s:4.1f} ({severity_label(s):9s}) | {vec}")
