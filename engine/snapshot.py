"""Compact daily snapshot: one small JSON per day under snapshots/."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SNAPSHOT_DIR = ROOT / "snapshots"


def build_snapshot(results_doc: dict) -> dict:
    controls = []
    for r in results_doc.get("results", []):
        controls.append(
            {
                "control_id": r["control_id"],
                "status": r["status"],
                "severity": r["severity"],
                "evidence_sha256": (r.get("evidence_sha256") or "")[:19],
                "reason": r.get("reason", "")[:160],
            }
        )
    summary = results_doc.get("summary", {})
    return {
        "snapshot_date": results_doc["snapshot_date"],
        "generated_at": results_doc.get("run_id", ""),
        "is_fixture_run": results_doc.get("is_fixture_run", False),
        "summary": {
            k: summary.get(k)
            for k in (
                "total",
                "pass",
                "partial",
                "fail",
                "na",
                "error",
                "applicable",
                "score_pct",
                "raw_pass_pct",
                "critical_fails",
                "high_fails",
                "stale_evidence",
            )
        },
        "controls": controls,
    }


def write_snapshot(results_doc: dict, snapshot_dir: str | Path | None = None) -> Path:
    out_dir = Path(snapshot_dir or DEFAULT_SNAPSHOT_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    snap = build_snapshot(results_doc)
    path = out_dir / f"{snap['snapshot_date']}.json"
    path.write_text(json.dumps(snap, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def load_snapshots(snapshot_dir: str | Path | None = None) -> list[dict]:
    out_dir = Path(snapshot_dir or DEFAULT_SNAPSHOT_DIR)
    snaps = []
    if not out_dir.exists():
        return snaps
    for path in sorted(out_dir.glob("????-??-??.json")):
        try:
            snaps.append(json.loads(path.read_text(encoding="utf-8")))
        except json.JSONDecodeError:
            continue
    return snaps


def previous_snapshot(snapshot_dir: str | Path | None, date: str) -> dict | None:
    snaps = [s for s in load_snapshots(snapshot_dir) if s.get("snapshot_date", "") < date]
    return snaps[-1] if snaps else None
