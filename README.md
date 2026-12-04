# БПЗ — Розрахунково-графічна робота (Варіант 18)

Аудит захищеності вебзастосунку OWASP NodeGoat (профіль «конфігурація безпеки», варіант 18).

## Структура репозиторію
- 	hreat_model/ — DFD (dfd.mmd) та розрахунок CVSS v3.1 (cvss.py, scoring.py)
- udit_tools/ — конфігурація ESLint security, сканер секретів/конфігурації, генератор SBOM та скрипти перевірки до/після
- 
emediation_fixes.patch — повний патч усунення вразливостей V-01..V-07 на гілці ix/security-misconfig-v18
- 	ests/ — регресійні тести безпеки (	est_security_regression.py) та Dockerfile.test
- *_before.json, *_after.json, sbom_nodegoat.json, pytest_after.txt — артефакти сканувань до/після усунення
- РГР_Сатиренко_Павло_ІП-31.pdf — оформлений звіт РГР
