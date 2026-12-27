#!/usr/bin/env bash
# Build the whole offline pipeline for a snapshot date:
# validate -> collect fixtures -> evaluate -> snapshot -> report -> diff report.
# Usage: scripts/build_all.sh [--date YYYY-MM-DD] [--profile demo|clean]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
PY="${PY:-.venv/bin/python}"
if [ ! -x "$PY" ]; then
  PY="python3"
fi

DATE="2026-12-27"
PROFILE="demo"
while [ $# -gt 0 ]; do
  case "$1" in
    --date) DATE="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

echo "[1/6] validate catalogue"
"$PY" scripts/validate_catalogue.py

echo "[2/6] collect fixture evidence (profile=$PROFILE)"
"$PY" scripts/demo_collect.py --date "$DATE" --profile "$PROFILE"

echo "[3/6] evaluate controls"
"$PY" -m engine.runner --date "$DATE"

echo "[4/6] write snapshot"
"$PY" - <<PY
from pathlib import Path
import json
from engine.snapshot import write_snapshot
doc = json.loads(Path("results/$DATE.json").read_text())
p = write_snapshot(doc)
print("snapshot:", p)
PY

echo "[5/6] build HTML report"
"$PY" report/build_report.py --date "$DATE"

echo "[6/6] diff report (previous snapshot if any)"
"$PY" report/diff_report.py --date "$DATE"

echo "done: report/out/$DATE/index.html, results/$DATE.json, snapshots/$DATE.json"
