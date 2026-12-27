"""Scoring: theme scorecards, severity weights, weighted readiness score."""
from __future__ import annotations

from collections import defaultdict

from .models import SEVERITIES

WEIGHTS = {"critical": 4, "high": 3, "medium": 2, "low": 1}
STATUSES = ("pass", "fail", "partial", "na", "error")


def summarize(results: list[dict]) -> dict:
    counts = {s: 0 for s in STATUSES}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    applicable = counts["pass"] + counts["partial"] + counts["fail"] + counts["error"]
    weighted_applicable = sum(
        WEIGHTS.get(r.get("severity", "medium"), 1)
        for r in results
        if r["status"] in ("pass", "partial", "fail")
    )
    weighted_passed = sum(
        WEIGHTS.get(r.get("severity", "medium"), 1) for r in results if r["status"] == "pass"
    )
    score_pct = round(100.0 * weighted_passed / weighted_applicable) if weighted_applicable else None
    raw_pass_pct = round(100.0 * counts["pass"] / applicable) if applicable else None
    return {
        "total": len(results),
        **counts,
        "applicable": applicable,
        "weighted_applicable": weighted_applicable,
        "weighted_passed": weighted_passed,
        "score_pct": score_pct,
        "raw_pass_pct": raw_pass_pct,
        "critical_fails": sum(1 for r in results if r["status"] in ("fail", "partial") and r["severity"] == "critical"),
        "high_fails": sum(1 for r in results if r["status"] in ("fail", "partial") and r["severity"] == "high"),
        "stale_evidence": sum(1 for r in results if r.get("stale")),
    }


def by_theme(results: list[dict]) -> list[dict]:
    """Per-theme scorecards, deterministic ordering by theme name."""
    groups: dict[str, list[dict]] = defaultdict(list)
    for r in results:
        groups[r.get("theme", "Uncategorised")].append(r)
    cards = []
    for theme in sorted(groups):
        rows = groups[theme]
        s = summarize(rows)
        open_gaps = sorted(
            [r for r in rows if r["status"] in ("fail", "partial")],
            key=lambda r: (SEVERITIES.index(r["severity"]), r["control_id"]),
        )
        cards.append(
            {
                "theme": theme,
                "summary": s,
                "open_gaps": open_gaps[:3],
                "open_gap_count": len(open_gaps),
            }
        )
    return cards


def by_framework(results: list[dict]) -> list[dict]:
    groups: dict[str, list[dict]] = defaultdict(list)
    for r in results:
        groups[r.get("framework", "Unknown")].append(r)
    order = ["ISO27001:2022", "SOC2:TSC", "DPDP:2023", "NIST:CSF2.0"]
    out = []
    for fw in order:
        if fw in groups:
            out.append({"framework": fw, "summary": summarize(groups[fw])})
    return out


def gap_register(results: list[dict]) -> list[dict]:
    gaps = [r for r in results if r["status"] in ("fail", "partial")]
    return sorted(
        gaps,
        key=lambda r: (
            0 if r["status"] == "fail" else 1,
            SEVERITIES.index(r["severity"]),
            -int(r.get("evidence_collected_at", "")[:10].replace("-", "") or 0),
            r["control_id"],
        ),
    )
