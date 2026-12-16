# Как обновлять репозиторий

1. **Шаблоны upstream** — `scripts/sync_upstreams.py` клонирует/обновляет
   `projectdiscovery/nuclei-templates` в `.cache/upstream`, отбирает релевантные
   Next.js/React файлы и сравнивает SHA-256 с `sources.lock.json`.
   Отчёт: `reports/upstream-diff.md`.
2. **Advisories** — `scripts/update_advisories.py` обновляет `data/advisories.json`
   из GitHub Advisory API, OSV.dev, CISA KEV и EPSS и пересобирает
   `docs/coverage.md`.

Еженедельный сценарий:

```bash
./scripts/update.sh            # отчёт, templates/ не меняются
./scripts/update.sh --apply    # импорт новых безопасных upstream-шаблонов
make test && make validate
```

`--apply` импортирует только новые файлы (не из `update-policy.yaml`, не дубли ID,
не intrusive, только GET/HEAD, без raw-запросов) в `templates/upstream/<source>/`.
Курируемые шаблоны в `templates/nextjs`, `templates/react`, `templates/intrusive`
не перезаписываются. Для изменений уже импортированных файлов используйте
`--update-existing`.

Проверка перед коммитом:

```bash
make validate   # nuclei -validate -t templates
make test       # smoke-тесты positive/negative на mock-сервере
make dedupe     # уникальность ID и политика тегов
make manifest   # templates.manifest.json + docs/templates.md
```

После обновления `data/advisories.json` проверьте сопоставление версий:

```bash
python3 scripts/check_nextjs_version.py --url https://example.com/ --pretty
```

Скрипт определяет версию Next.js/React по JS-чанкам и матчит её с диапазонами
advisories; medium/low включаются только явным `--severity`.
