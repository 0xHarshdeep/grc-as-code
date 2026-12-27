"""Compare two snapshots: new failures, fixed, status flips, evidence changes."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SNAPSHOT_DIR = ROOT / "snapshots"


def diff_snapshots(today: dict, previous: dict | None) -> dict:
    today_controls = {c["control_id"]: c for c in today.get("controls", [])}
    prev_controls = {c["control_id"]: c for c in (previous or {}).get("controls", [])}

    new_failures = []
    fixed = []
    status_changes = []
    newly_partial = []
    evidence_changed = []
    added = []
    removed = []

    for cid, cur in sorted(today_controls.items()):
        prev = prev_controls.get(cid)
        if prev is None:
            added.append(cid)
            if cur["status"] in ("fail", "partial"):
                # First observation of an existing gap is not a "new failure".
                pass
            continue
        cur_status, prev_status = cur["status"], prev["status"]
        if cur_status != prev_status:
            status_changes.append(
                {
                    "control_id": cid,
                    "severity": cur["severity"],
                    "from": prev_status,
                    "to": cur_status,
                    "reason": cur.get("reason", ""),
                }
            )
            if cur_status == "fail" and prev_status in ("pass", "partial", "na", "error"):
                new_failures.append(
                    {
                        "control_id": cid,
                        "severity": cur["severity"],
                        "previous_status": prev_status,
                        "reason": cur.get("reason", ""),
                    }
                )
            elif cur_status == "partial" and prev_status == "pass":
                newly_partial.append(
                    {
                        "control_id": cid,
                        "severity": cur["severity"],
                        "previous_status": prev_status,
                        "reason": cur.get("reason", ""),
                    }
                )
            elif cur_status == "pass" and prev_status in ("fail", "partial", "error"):
                fixed.append(
                    {
                        "control_id": cid,
                        "severity": cur["severity"],
                        "previous_status": prev_status,
                        "reason": cur.get("reason", ""),
                    }
                )
        elif cur.get("evidence_sha256") and prev.get("evidence_sha256") and cur["evidence_sha256"] != prev["evidence_sha256"]:
            evidence_changed.append(cid)

    for cid in sorted(set(prev_controls) - set(today_controls)):
        removed.append(cid)

    high_critical_new = [f for f in new_failures if f["severity"] in ("high", "critical")]
    return {
        "date": today.get("snapshot_date"),
        "previous_date": (previous or {}).get("snapshot_date"),
        "counts": {
            "new_failures": len(new_failures),
            "new_high_or_critical": len(high_critical_new),
            "fixed": len(fixed),
            "status_changes": len(status_changes),
            "newly_partial": len(newly_partial),
            "evidence_changed": len(evidence_changed),
            "added": len(added),
            "removed": len(removed),
        },
        "new_failures": new_failures,
        "fixed": fixed,
        "status_changes": status_changes,
        "newly_partial": newly_partial,
        "evidence_changed": evidence_changed,
        "added": added,
        "removed": removed,
        "score_change": _score_change(today, previous),
    }


def _score_change(today: dict, previous: dict | None) -> dict:
    cur = (today.get("summary") or {}).get("score_pct")
    prev = ((previous or {}).get("summary") or {}).get("score_pct")
    delta = None
    if cur is not None and prev is not None:
        delta = cur - prev
    return {"from": prev, "to": cur, "delta": delta}


def main() -> None:
    ap = argparse.ArgumentParser(description="Diff two GRC snapshots")
    ap.add_argument("--today", required=True)
    ap.add_argument("--previous", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--fail-on-critical", action="store_true")
    args = ap.parse_args()

    today_path = Path(args.today)
    today = json.loads(today_path.read_text(encoding="utf-8"))
    if args.previous:
        prev = json.loads(Path(args.previous).read_text(encoding="utf-8"))
    else:
        from .snapshot import previous_snapshot

        prev = previous_snapshot(DEFAULT_SNAPSHOT_DIR.parent / "snapshots", today["snapshot_date"])
    out = diff_snapshots(today, prev)
    text = json.dumps(out, indent=2, sort_keys=True)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    if args.fail_on_critical and out["counts"]["new_high_or_critical"] > 0:
        sys.exit(2)


if __name__ == "__main__":
    main()
