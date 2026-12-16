PYTHON ?= $(shell if [ -x .venv/bin/python ]; then echo .venv/bin/python; else echo python3; fi)
NUCLEI ?= nuclei
TARGET ?= https://example.com

.PHONY: help validate test dedupe manifest advisories update update-apply scan scan-critical scan-urgent scan-intrusive

help:
	@echo "make validate       - nuclei -validate -t templates"
	@echo "make test           - smoke-test templates against local mock server"
	@echo "make dedupe         - template ID and policy check"
	@echo "make manifest       - rebuild templates.manifest.json and docs/templates.md"
	@echo "make advisories     - refresh OSV/GitHub advisories and docs/coverage.md"
	@echo "make update         - fetch upstream templates + refresh advisories/reports"
	@echo "make update-apply   - import new safe upstream templates and validate"
	@echo "make scan TARGET=https://site.tld - safe scan (no intrusive)"
	@echo "make scan-critical TARGET=https://site.tld - critical+high non-intrusive profile"
	@echo "make scan-urgent TARGET=https://site.tld - critical-only non-intrusive profile"
	@echo "make scan-intrusive TARGET=https://site.tld - includes exploit-style templates (authorization only)"

validate:
	$(NUCLEI) -validate -t templates

test:
	$(PYTHON) tests/test_templates.py

dedupe:
	$(PYTHON) scripts/dedupe.py

manifest:
	$(PYTHON) scripts/build_manifest.py

advisories:
	$(PYTHON) scripts/update_advisories.py

update:
	./scripts/update.sh

update-apply:
	./scripts/update.sh --apply

scan:
	$(NUCLEI) -u $(TARGET) -t templates -etags intrusive -severity critical,high,medium -stats

scan-critical:
	$(NUCLEI) -u $(TARGET) -t templates -profile profiles/nextjs-critical.yml -stats

scan-urgent:
	$(NUCLEI) -u $(TARGET) -t templates -profile profiles/nextjs-critical-only.yml -stats

scan-intrusive:
	@echo "WARNING: includes templates/intrusive (RCE/cache-poisoning checks); only with explicit authorization"
	$(NUCLEI) -u $(TARGET) -t templates -severity critical,high -stats
