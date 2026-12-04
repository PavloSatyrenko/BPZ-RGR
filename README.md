# БПЗ — Розрахунково-графічна робота (Варіант 18)

Аудит захищеності вебзастосунку OWASP NodeGoat (профіль «конфігурація безпеки», варіант 18).

## Структура репозиторію
- `threat_model/` — DFD (`dfd.mmd`) та розрахунок CVSS v3.1 (`cvss.py`, `scoring.py`)
- `audit_tools/` — конфігурація ESLint security, сканер секретів/конфігурації, генератор SBOM та скрипти перевірки до/після
- `remediation_fixes.patch` — повний патч усунення вразливостей V-01..V-07
- `tests/` — регресійні тести безпеки (`test_security_regression.py`) та `Dockerfile.test`
- `*_before.json`, `*_after.json`, `sbom_nodegoat.json`, `pytest_after.txt` — артефакти сканувань до/після усунення
- `РГР_Сатиренко_Павло_ІП-31.pdf` — оформлений звіт РГР за ДСТУ 3008:2015

## Запуск стенда в Docker і перевірка регресійних тестів

```bash
# 1. Клонування цільового застосунку та застосування патчу виправлень
git clone https://github.com/OWASP/NodeGoat.git
cd NodeGoat
git apply ../remediation_fixes.patch

# 2. Ізольований запуск стенда (порт публікується лише на 127.0.0.1:4000)
docker compose up -d --build

# 3. Запуск регресійних тестів безпеки (9/9 passed)
cd ..
pytest -v tests/test_security_regression.py
```
