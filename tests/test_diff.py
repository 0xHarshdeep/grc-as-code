"""Diff semantics between two snapshots."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from engine.diff import diff_snapshots
from engine.snapshot import build_snapshot


def _snap(date: str, controls: list[dict], score: int = 50) -> dict:
    return {
        "snapshot_date": date,
        "summary": {"score_pct": score, "total": len(controls)},
        "controls": controls,
    }


def test_diff_baseline_when_no_previous():
    today = _snap("2026-12-27", [{"control_id": "A", "status": "fail", "severity": "critical", "reason": "x"}])
    d = diff_snapshots(today, None)
    assert d["previous_date"] is None
    assert d["counts"]["new_failures"] == 0
    assert d["counts"]["new_high_or_critical"] == 0
    assert d["counts"]["added"] == 1
    assert d["score_change"] == {"from": None, "to": 50, "delta": None}


def test_diff_detects_new_failure_regression_fixed_partial_evidence_removed():
    prev = _snap(
        "2026-12-26",
        [
            {"control_id": "A", "status": "pass", "severity": "critical", "evidence_sha256": "aaa", "reason": ""},
            {"control_id": "B", "status": "fail", "severity": "high", "evidence_sha256": "bbb", "reason": "old"},
            {"control_id": "C", "status": "pass", "severity": "medium", "evidence_sha256": "ccc", "reason": ""},
            {"control_id": "D", "status": "pass", "severity": "low", "evidence_sha256": "ddd", "reason": ""},
            {"control_id": "E", "status": "pass", "severity": "low", "evidence_sha256": "eee", "reason": ""},
            {"control_id": "R", "status": "pass", "severity": "low", "evidence_sha256": "rrr", "reason": ""},
        ],
        score=60,
    )
    today = _snap(
        "2026-12-27",
        [
            {"control_id": "A", "status": "fail", "severity": "critical", "evidence_sha256": "aaa", "reason": "mfa off"},
            {"control_id": "B", "status": "pass", "severity": "high", "evidence_sha256": "bbb", "reason": "fixed"},
            {"control_id": "C", "status": "partial", "severity": "medium", "evidence_sha256": "ccc", "reason": "stale"},
            {"control_id": "D", "status": "pass", "severity": "low", "evidence_sha256": "ddd2", "reason": ""},
            {"control_id": "N", "status": "fail", "severity": "high", "evidence_sha256": "nnn", "reason": "new"},
        ],
        score=40,
    )
    d = diff_snapshots(today, prev)
    assert d["previous_date"] == "2026-12-26"
    assert [f["control_id"] for f in d["new_failures"]] == ["A"]
    assert d["counts"]["new_high_or_critical"] == 1
    assert [f["control_id"] for f in d["fixed"]] == ["B"]
    assert [f["control_id"] for f in d["newly_partial"]] == ["C"]
    assert d["evidence_changed"] == ["D"]
    assert d["added"] == ["N"]
    assert d["removed"] == ["E", "R"]
    assert d["score_change"] == {"from": 60, "to": 40, "delta": -20}
    assert {s["control_id"]: (s["from"], s["to"]) for s in d["status_changes"]} == {
        "A": ("pass", "fail"),
        "B": ("fail", "pass"),
        "C": ("pass", "partial"),
    }


def test_build_snapshot_is_compact_and_keeps_summary():
    doc = {
        "snapshot_date": "2026-12-27",
        "run_id": "run-x",
        "is_fixture_run": True,
        "summary": {"total": 1, "pass": 1, "score_pct": 100},
        "results": [
            {
                "control_id": "ISO-A.5.1",
                "status": "pass",
                "severity": "high",
                "evidence_sha256": "a" * 64,
                "reason": "ok",
                "title": "not kept",
            }
        ],
    }
    snap = build_snapshot(doc)
    assert snap["snapshot_date"] == "2026-12-27"
    assert snap["summary"]["score_pct"] == 100
    row = snap["controls"][0]
    assert set(row) == {"control_id", "status", "severity", "evidence_sha256", "reason"}
    assert len(row["evidence_sha256"]) == 19


def test_engine_diff_cli_writes_json(tmp_path):
    root = Path(__file__).resolve().parent.parent
    prev = tmp_path / "prev.json"
    today = tmp_path / "today.json"
    out = tmp_path / "diff.json"
    prev.write_text(json.dumps(_snap("2026-12-26", [{"control_id": "A", "status": "pass", "severity": "low"}])), encoding="utf-8")
    today.write_text(json.dumps(_snap("2026-12-27", [{"control_id": "A", "status": "fail", "severity": "high"}])), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "engine.diff", "--today", str(today), "--previous", str(prev), "--out", str(out)],
        cwd=root,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    diff = json.loads(out.read_text(encoding="utf-8"))
    assert diff["counts"]["new_failures"] == 1
    assert diff["counts"]["new_high_or_critical"] == 1
    proc2 = subprocess.run(
        [sys.executable, "-m", "engine.diff", "--today", str(today), "--previous", str(prev), "--fail-on-critical"],
        cwd=root,
        capture_output=True,
        text=True,
    )
    assert proc2.returncode == 2
