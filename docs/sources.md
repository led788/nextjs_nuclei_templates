# Источники актуальных уязвимостей Next.js / React

## Реестры и API (используются автоматически)

| Источник | URL | Что берём |
|---|---|---|
| GitHub Advisory Database | https://github.com/advisories · `https://api.github.com/advisories?ecosystem=npm&affects=<pkg>` | GHSA/CVE, severity, CVSS, EPSS, затронутые диапазоны, patched версии, ссылки |
| OSV.dev | `https://api.osv.dev/v1/query` | Кросс-проверка, алиасы, дополнительные ссылки |
| CISA KEV | https://www.cisa.gov/known-exploited-vulnerabilities-catalog | Признак известной эксплуатации (`known_exploited`) |
| EPSS | значения в ответе GitHub Advisory API | Вероятность эксплуатации в ближайшие 30 дней |
| ProjectDiscovery nuclei-templates | https://github.com/projectdiscovery/nuclei-templates | Готовые шаблоны, синхронизация в `templates/upstream/projectdiscovery` |

Отслеживаемые npm-пакеты: `next`, `react`, `react-dom`, `react-server-dom-webpack`,
`react-server-dom-turbopack`, `react-server-dom-parcel`.

## Вендорские advisories и исследования

- Next.js GitHub Security Advisories — https://github.com/vercel/next.js/security/advisories
- Next.js security releases — https://nextjs.org/blog (разделы security release)
- React GitHub Security Advisories — https://github.com/react/react/security/advisories
- React blog — https://react.dev/blog (React Server Components advisories)
- Vercel changelog / security bulletins — https://vercel.com/changelog
- NVD / CVE record — https://nvd.nist.gov · https://www.cve.org
- Исследования и разборы: Assetnote, Wiz, Lachlan Davidson (React2Shell), Hash Security
  (RSC typed-array RCE, Oct 2026), Cloudflare Zero Wire, zhero-web-sec (Next.js middleware
  и cache poisoning), Hacktron (CVE-2026-44578).

## Обновление данных

```bash
.venv/bin/python scripts/update_advisories.py          # сеть
.venv/bin/python scripts/update_advisories.py --offline # только coverage из JSON
```

Скрипт пишет `data/advisories.json` (96 записей на 2026-12-15: 84 `next`, 9 RSC
packages, 2 `react`, 1 `react-dom`) и `docs/coverage.md`.
