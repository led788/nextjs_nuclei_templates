# Next.js / React Nuclei Templates

Набор Nuclei-шаблонов для проверки безопасности сайтов на **Next.js** и **React**
(включая React Server Components / App Router), с обновляемым реестром уязвимостей
и скриптами синхронизации с upstream-источниками.

- **23 шаблона**: 21 безопасный и 2 intrusive (`templates/intrusive`, только с разрешения).
- **Актуальные источники уязвимостей** (обновляются скриптом `scripts/update_advisories.py`):
  GitHub Advisory Database, OSV.dev, CISA KEV, EPSS, ProjectDiscovery `nuclei-templates`,
  Next.js / React security advisories, NVD/CVE-записи (ссылки в `data/advisories.json`).
- **Обновление шаблонов**: `scripts/sync_upstreams.py` тянет `projectdiscovery/nuclei-templates`,
  находит релевантные Next.js/React шаблоны, пишет diff и умеет импортировать новые безопасные.

## Что внутри

### Next.js
- Детект: `nextjs-detect`, `nextjs-app-router-detect` (RSC / `self.__next_f`).
- Экспозиции: `nextjs-source-map-exposure`, `nextjs-config-exposure`,
  `nextjs-env-exposure`, `nextjs-public-env-exposure`.
- Уязвимости: `CVE-2025-29927` (middleware authorization bypass),
  `CVE-2020-5284` (LFI), `CVE-2024-34351` (Server Actions SSRF, OAST),
  `CVE-2026-94486` (dev MCP endpoint), а также импортированные из ProjectDiscovery
  `CVE-2017-16877`, `CVE-2018-6184`, `CVE-2026-44578`.
- Intrusive: `nextjs-middleware-cache` (cache poisoning).

### React / React Server Components
- Детект: `react-detect`, `react-server-components-detect`.
- Уязвимости: `CVE-2025-55184` (RSC DoS, version-check).
- Intrusive: `CVE-2025-55182` (React2Shell, React Server Components RCE).

## Быстрый старт

```bash
git clone git@github.com:led788/nextjs_nuclei_templates.git
cd nextjs_nuclei_templates
python3 -m pip install -r requirements.txt

# Проверка шаблонов Nuclei
nuclei -validate -t templates
make validate

# Smoke-тесты на локальном mock-сервере (positive + negative)
make test

# Безопасный скан (без intrusive)
make scan TARGET=https://example.com

# Только critical + high, без intrusive
make scan-critical TARGET=https://example.com

# Intrusive (RCE/exploit-style, только с разрешения!)
make scan-intrusive TARGET=https://example.com
```

## Проверка версии Next.js/React по advisories

Кроме Nuclei-шаблонов, репозиторий содержит `scripts/check_nextjs_version.py`: он
забирает страницу и JS-чанки `/ _next/static/...`, находит `window.next={version:"..."}`
и версию React, затем сверяет её с диапазонами из `data/advisories.json` (GitHub/OSV)
и выводит JSON с подходящими critical/high advisories.

```bash
python3 scripts/check_nextjs_version.py --url https://example.com/
python3 scripts/check_nextjs_version.py --url https://example.com/ --pretty
python3 scripts/check_nextjs_version.py --url https://example.com/ --severity critical,high,medium
```

В SiteScrape этот скрипт выполняется на сервере сканирования вместе с Nuclei для
Next.js-сайтов; найденные advisories записываются в `findings` с `producer=nuclei`.

## Обновление

```bash
./scripts/update.sh                 # обновить upstream diff + advisories + coverage/manifest
./scripts/update.sh --apply         # импортировать новые безопасные upstream-шаблоны
./scripts/update.sh --offline       # пересобрать coverage из data/advisories.json
```

Что делают скрипты:

- `scripts/sync_upstreams.py` — клонирует/обновляет upstream в `.cache/upstream`,
  сравнивает ID/SHA-256 с `sources.lock.json`, пишет `reports/upstream-diff.md`.
  С `--apply` импортирует только новые безопасные (GET/HEAD, не intrusive) шаблоны
  в `templates/upstream/<source>/`; курируемые шаблоны не перезаписываются.
- `scripts/update_advisories.py` — собирает advisories из GitHub Advisory API и OSV,
  обогащает CISA KEV и EPSS, сохраняет `data/advisories.json` и генерирует
  `docs/coverage.md` (сопоставление всех advisories с шаблонами).
- `scripts/dedupe.py` — проверка уникальности ID и политики тегов/reference.
- `scripts/build_manifest.py` — `templates.manifest.json` и `docs/templates.md`.

## Структура

```
templates/
  nextjs/{detect,exposure,vuln}/   # курируемые Next.js шаблоны
  react/{detect,vuln}/             # курируемые React / RSC шаблоны
  intrusive/                       # exploit-style шаблоны (CVE-2025-55182, cache poisoning)
  upstream/projectdiscovery/       # новые безопасные релевантные шаблоны из upstream
profiles/                          # critical / critical+high non-intrusive профили
scripts/                           # обновление, advisories, dedupe, manifest
data/advisories.json               # 96 advisories (Next.js, React, RSC) + sources
docs/coverage.md                   # покрытие advisories шаблонами
docs/templates.md                  # таблица шаблонов (генерируется)
sources.lock.json                  # lock upstream-файлов
tests/mock_server.py               # positive/negative mock для smoke-тестов
```

## Источники уязвимостей

Подробно — в [docs/sources.md](docs/sources.md). Основные:

- [GitHub Advisory Database](https://github.com/advisories) / REST API `/advisories`
- [OSV.dev](https://osv.dev/) API
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), EPSS (GitHub API)
- [Next.js Security Advisories](https://github.com/vercel/next.js/security/advisories)
- [React Security Advisories](https://github.com/react/react/security/advisories)
- [ProjectDiscovery nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)

## Безопасность

`templates/intrusive/` отправляет exploit-подобные запросы (включая проверку RCE
CVE-2025-55182 и cache poisoning). Запускайте только на системах, которыми владеете
или на тестирование которых есть письменное разрешение. Обычный `make scan` и профили
исключают intrusive-шаблоны.

## Лицензия

MIT (см. `LICENSE`). Часть шаблонов основана на ProjectDiscovery `nuclei-templates`
(MIT) и шаблонах сообщества — атрибуция в `NOTICE.md`.
