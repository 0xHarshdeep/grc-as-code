#!/usr/bin/env python3
"""Print measured metrics for the latest results (paste into README metrics block).

Every value is computed from real files in this repository: catalogue,
crosswalk, check registry, latest results/<date>.json and run evidence
envelopes. No placeholder numbers.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import checks  # noqa: F401
from checks.registry import REGISTRY
from engine.catalogue import count_by_framework, load_catalogue, load_crosswalk
from engine.snapshot import load_snapshots


def _latest_results(results_dir: Path) -> tuple[str, dict]:
    paths = sorted(results_dir.glob("????-??-??.json"))
    if not paths:
        raise SystemExit("no results/*.json found; run make demo first")
    path = paths[-1]
    return path.stem, json.loads(path.read_text(encoding="utf-8"))


def _profile(results_dir: Path, doc: dict) -> str:
    date = doc.get("snapshot_date", "")
    raw_dir = ROOT / "evidence" / "raw" / date
    for path in sorted(raw_dir.glob("*.json")):
        try:
            meta = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        if meta.get("fixture_profile"):
            return str(meta["fixture_profile"])
        if meta.get("is_fixture"):
            return "fixture"
    return "live"


def _latest_evidence_time(results_dir: Path, doc: dict) -> tuple[str, float | None]:
    """Return (newest collected_at, age hours from now)."""
    date = doc.get("snapshot_date", "")
    raw_dir = ROOT / "evidence" / "raw" / date
    newest = None
    newest_dt = None
    for path in sorted(raw_dir.glob("*.json")):
        try:
            meta = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        ts = meta.get("collected_at", "")
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        except Exception:
            continue
        if newest_dt is None or dt > newest_dt:
            newest_dt, newest = dt, ts
    age = None
    if newest_dt is not None:
        age = round((datetime.now(timezone.utc) - newest_dt).total_seconds() / 3600.0, 1)
    return newest or "", age


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Print measured metrics from repository files")
    ap.add_argument("--results-dir", default=str(ROOT / "results"))
    ap.add_argument("--markdown", action="store_true", help="Print markdown table (default)")
    args = ap.parse_args(argv)

    controls = load_catalogue()
    counts = count_by_framework(controls)
    manual = sum(1 for c in controls if c.manual)
    automated = len(controls) - manual
    used = {c.check for c in controls if c.check}
    mappings = load_crosswalk()
    date, doc = _latest_results(Path(args.results_dir))
    s = doc["summary"]
    profile = _profile(Path(args.results_dir), doc)
    newest_ts, age = _latest_evidence_time(Path(args.results_dir), doc)
    snapshots = load_snapshots()
    real_status = sum(1 for r in doc["results"] if r["status"] in ("pass", "fail"))
    rows = [
        ("Latest snapshot date / profile", f"{date} / {profile}"),
        ("Controls in catalogue", f"{len(controls)} (ISO {counts['ISO27001:2022']} · SOC 2 {counts['SOC2:TSC']} · DPDP {counts['DPDP:2023']} · CSF {counts['NIST:CSF2.0']})"),
        ("Automated / manual-evidence", f"{automated} / {manual}"),
        ("Check functions implemented", f"{len(REGISTRY)} ({len(used)} referenced by catalogue)"),
        ("Controls returning pass/fail from evidence", f"{real_status} of {len(controls)}"),
        ("Weighted readiness score", f"{s['score_pct']}% (weighted {s['weighted_passed']}/{s['weighted_applicable']})"),
        ("Counts", f"{s['pass']} pass · {s['partial']} partial · {s['fail']} fail · {s['na']} na · {s['error']} error"),
        ("Open critical / high gaps", f"{s['critical_fails']} / {s['high_fails']}"),
        ("Cross-framework mappings", f"{len(mappings)} across 4 frameworks"),
        ("Committed snapshots", f"{len(snapshots)} ({snapshots[0]['snapshot_date']} → {snapshots[-1]['snapshot_date']})" if snapshots else "0"),
        ("Latest evidence collected_at", f"{newest_ts} ({age} h old at metrics time)" if newest_ts else "n/a"),
        ("Fixture run?", "yes (offline fixture evidence, no live account connected)" if doc.get("is_fixture_run") else "no"),
    ]
    if args.markdown:
        print("| Metric | Value |")
        print("|---|---|")
        for label, value in rows:
            print(f"| {label} | `{value}` |")
    else:
        for label, value in rows:
            print(f"{label}: {value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
