#!/usr/bin/env python3
"""Print and optionally save the diff between a snapshot and the previous one."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.diff import diff_snapshots
from engine.snapshot import previous_snapshot


def main() -> int:
    ap = argparse.ArgumentParser(description="What changed since the previous GRC snapshot")
    ap.add_argument("--date", required=True, help="Snapshot date YYYY-MM-DD")
    ap.add_argument("--snapshots-dir", default=str(ROOT / "snapshots"))
    ap.add_argument("--out", default=None, help="Optional path for diff JSON")
    ap.add_argument("--json", action="store_true", help="Print JSON instead of a text summary")
    ap.add_argument("--fail-on-critical", action="store_true")
    args = ap.parse_args()

    snap_dir = Path(args.snapshots_dir)
    today_path = snap_dir / f"{args.date}.json"
    if not today_path.exists():
        print(f"diff_report: snapshot not found: {today_path}", file=sys.stderr)
        return 1
    today = json.loads(today_path.read_text(encoding="utf-8"))
    prev = previous_snapshot(snap_dir, args.date)
    diff = diff_snapshots(today, prev)

    out_path = Path(args.out) if args.out else ROOT / "report" / "out" / args.date / "diff.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(diff, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(diff, indent=2, sort_keys=True))
    else:
        c = diff["counts"]
        print(f"diff {diff['date']} vs {diff['previous_date'] or '(no previous snapshot - baseline)'}")
        print(
            f"  new_failures={c['new_failures']} new_high_or_critical={c['new_high_or_critical']} "
            f"fixed={c['fixed']} status_changes={c['status_changes']} newly_partial={c['newly_partial']} "
            f"evidence_changed={c['evidence_changed']} added={c['added']} removed={c['removed']}"
        )
        sc = diff["score_change"]
        print(f"  score: {sc['from']}% -> {sc['to']}% (delta={sc['delta']})")
        for f in diff["new_failures"]:
            print(f"  NEW FAIL  {f['control_id']} [{f['severity']}] was {f['previous_status']}: {f['reason']}")
        for f in diff["fixed"]:
            print(f"  FIXED     {f['control_id']} [{f['severity']}] was {f['previous_status']}")
        for f in diff["newly_partial"]:
            print(f"  PARTIAL   {f['control_id']} [{f['severity']}] was {f['previous_status']}")
        if diff["evidence_changed"]:
            print(f"  evidence hash changed for {len(diff['evidence_changed'])} control(s)")
        print(f"  wrote {out_path.relative_to(ROOT) if out_path.is_relative_to(ROOT) else out_path}")
    if args.fail_on_critical and diff["counts"]["new_high_or_critical"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
