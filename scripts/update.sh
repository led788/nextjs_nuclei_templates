#!/usr/bin/env bash
# Refresh upstream template status, advisory data, manifest and validation.
#
# Usage:
#   ./scripts/update.sh                 # fetch + report only (templates untouched)
#   ./scripts/update.sh --apply         # import new safe relevant upstream templates
#   ./scripts/update.sh --offline       # regenerate coverage from saved JSON
#   ./scripts/update.sh --no-validate
set -euo pipefail

cd "$(dirname "$0")/.."

PYTHON="${PYTHON:-python3}"
if [[ -x ".venv/bin/python" ]]; then
  PYTHON=".venv/bin/python"
fi

APPLY=0
OFFLINE=0
NO_VALIDATE=0
UPDATE_EXISTING=0
for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --update-existing) APPLY=1; UPDATE_EXISTING=1 ;;
    --offline) OFFLINE=1 ;;
    --no-validate) NO_VALIDATE=1 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

echo "== upstream templates =="
SYNC_ARGS=()
if [[ "$APPLY" == "1" ]]; then SYNC_ARGS+=("--apply"); fi
if [[ "$UPDATE_EXISTING" == "1" ]]; then SYNC_ARGS+=("--update-existing"); fi
if [[ "$NO_VALIDATE" == "1" ]]; then SYNC_ARGS+=("--no-validate"); fi
"$PYTHON" scripts/sync_upstreams.py "${SYNC_ARGS[@]}"

echo "== advisories =="
if [[ "$OFFLINE" == "1" ]]; then
  "$PYTHON" scripts/update_advisories.py --offline
else
  "$PYTHON" scripts/update_advisories.py
fi

echo "== duplicate and policy check =="
"$PYTHON" scripts/dedupe.py

echo "== template manifest =="
"$PYTHON" scripts/build_manifest.py

if [[ "$NO_VALIDATE" != "1" ]] && command -v nuclei >/dev/null 2>&1; then
  echo "== nuclei validation =="
  nuclei -validate -t templates
else
  echo "nuclei not found or validation disabled; validation skipped" >&2
fi

echo
echo "Done. Review:"
echo "  reports/upstream-diff.md"
echo "  docs/coverage.md"
echo "  docs/templates.md"
echo "  reports/duplicates.md"
