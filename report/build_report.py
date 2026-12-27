#!/usr/bin/env python3
"""Render a static, self-contained HTML readiness report from results/<date>.json.

Deterministic for the same inputs: only results, snapshots, and evidence metadata
are read; no render-time clock is embedded. CSS is inlined and there is no JS.
"""
from __future__ import annotations

import argparse
import csv
import html
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from jinja2 import Environment, FileSystemLoader, select_autoescape

from engine.diff import diff_snapshots
from engine.snapshot import load_snapshots, previous_snapshot
from connectors.base import sanitize

TEMPLATE_DIR = ROOT / "report" / "templates"
ASSET_CSS = ROOT / "report" / "assets" / "report.css"
STATUS_LABEL = {
    "pass": "Pass",
    "fail": "Fail",
    "partial": "Partial",
    "na": "N/A",
    "error": "Error",
}
STATUS_ICON = {"pass": "✓", "fail": "✗", "partial": "◐", "na": "–", "error": "!"}
BAR_CLASS = {"pass": "bar-pass", "partial": "bar-partial", "fail": "bar-fail", "na": "bar-na", "error": "bar-error"}


class _HashableUndefined:
    """Quietly render missing optional fields as empty strings in templates."""


def _anchor(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(value).lower()).strip("-") or "n"


def _evidence_href(ref: str | None) -> str:
    """Relative link from report/out/<date>/index.html back to the repo root."""
    if not ref:
        return "#"
    return "../../../" + str(ref).lstrip("/")


def _bar(summary: dict) -> dict:
    total = max(int(summary.get("total") or 0), 0)
    if not total:
        return {}
    out = {}
    for status in ("pass", "partial", "fail", "error", "na"):
        count = int(summary.get(status) or 0)
        if count:
            out[status] = round(100.0 * count / total, 1)
    return out


def _evidence_sources(results_doc: dict, run_dir: Path) -> list[dict]:
    by_source: dict[str, dict] = {}
    date = results_doc.get("snapshot_date", "")
    for src, digest in sorted((results_doc.get("evidence_hashes") or {}).items()):
        path = run_dir / f"{src}.json"
        meta: dict = {}
        item_summary = ""
        if path.exists():
            try:
                meta = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                meta = {}
            data = meta.get("data") or {}
            parts = []
            if isinstance(data.get("users"), list):
                parts.append(f"{len(data['users'])} users")
            if isinstance(data.get("buckets"), list):
                parts.append(f"{len(data['buckets'])} buckets")
            if isinstance(data.get("repos"), list):
                parts.append(f"{len(data['repos'])} repos")
            if isinstance(data.get("trails"), list):
                parts.append(f"{len(data['trails'])} trails")
            if isinstance(data.get("detectors"), list):
                parts.append(f"{len(data['detectors'])} detectors")
            if isinstance(data.get("recorders"), list):
                parts.append(f"{len(data['recorders'])} recorders")
            if isinstance(data.get("roles"), list):
                parts.append(f"{len(data['roles'])} roles")
            item_summary = ", ".join(parts)
        by_source[src] = {
            "source": src,
            "evidence_ref": f"evidence/raw/{date}/{src}.json",
            "collected_at": (results_doc.get("evidence_collected_at") or {}).get(src, "") or meta.get("collected_at", ""),
            "api_version": meta.get("api_version", ""),
            "item_summary": item_summary,
            "calls": meta.get("calls", []),
            "sha256": str(digest).replace("sha256:", ""),
            "is_fixture": bool(meta.get("is_fixture", False)),
            "fixture_file": meta.get("fixture_file", ""),
            "fixture_note": meta.get("fixture_note", ""),
        }
    return [by_source[k] for k in sorted(by_source)]


def _fixture_profile(sources: list[dict], run_dir: Path) -> str:
    for path in sorted(run_dir.glob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        if doc.get("fixture_profile"):
            return str(doc["fixture_profile"])
    if sources:
        match = re.search(r"/(demo|clean)/", sources[0].get("fixture_file", ""))
        if match:
            return match.group(1)
    return "unknown"


def _gap_history(snapshots: list[dict], date: str) -> dict[str, dict]:
    """First seen / last changed for every open gap, derived from snapshot history."""
    history: dict[str, dict] = {}
    ordered = [s for s in snapshots if s.get("snapshot_date", "") <= date]
    for snap in ordered:
        d = snap.get("snapshot_date", "")
        for c in snap.get("controls", []):
            cid = c["control_id"]
            h = history.setdefault(cid, {"first_seen": d, "last_changed": d, "last_status": c["status"]})
            if c["status"] != h["last_status"]:
                h["last_changed"] = d
                h["last_status"] = c["status"]
    return history


def _trend_svg(trend: list[dict]) -> str:
    if len(trend) < 2:
        return ""
    width, height, pad = 680, 220, 44
    scores = [t.get("score_pct") or 0 for t in trend]
    n = len(trend)
    xs = [pad + i * (width - 2 * pad) / (n - 1) for i in range(n)]
    ys = [height - pad - (max(0, min(100, s)) / 100.0) * (height - 2 * pad) for s in scores]
    points = " ".join(f"{x:.1f},{y:.1f}" for x, y in zip(xs, ys))
    labels = []
    for i, t in enumerate(trend):
        if n > 8 and i % 2:
            continue
        labels.append(
            f'<text x="{xs[i]:.1f}" y="{height - 16}" font-size="10" text-anchor="middle" fill="#596575">{html.escape(t["snapshot_date"][5:])}</text>'
        )
        labels.append(
            f'<circle cx="{xs[i]:.1f}" cy="{ys[i]:.1f}" r="3" fill="#0b5cad"><title>{html.escape(t["snapshot_date"])}: {t.get("score_pct")}%</title></circle>'
        )
    grid = []
    for pct in (0, 25, 50, 75, 100):
        y = height - pad - (pct / 100.0) * (height - 2 * pad)
        grid.append(
            f'<line x1="{pad}" y1="{y:.1f}" x2="{width - pad}" y2="{y:.1f}" stroke="#e3e8ee" stroke-width="1"/>'
            f'<text x="{pad - 6}" y="{y + 3:.1f}" font-size="10" text-anchor="end" fill="#596575">{pct}%</text>'
        )
    return (
        f'<svg class="trend-svg" viewBox="0 0 {width} {height}" role="img" aria-label="Weighted readiness score over time">'
        + "".join(grid)
        + f'<polyline fill="none" stroke="#0b5cad" stroke-width="2" points="{points}"/>'
        + "".join(labels)
        + "</svg>"
    )


def _top_findings(gap_register: list[dict]) -> list[dict]:
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    status_order = {"fail": 0, "partial": 1}
    return sorted(
        gap_register,
        key=lambda r: (status_order.get(r["status"], 9), sev_order.get(r["severity"], 9), r["control_id"]),
    )[:3]


def _load_policy_mapping(path: Path) -> list[dict] | None:
    if not path.exists():
        return None
    rows = []
    with path.open(encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            rows.append({k: (v or "") for k, v in row.items()})
    return rows


def build_report(
    date: str,
    results_dir: str | Path | None = None,
    snapshots_dir: str | Path | None = None,
    out_root: str | Path | None = None,
    evidence_root: str | Path | None = None,
    policy_csv: str | Path | None = None,
) -> Path:
    results_dir = Path(results_dir or ROOT / "results")
    snapshots_dir = Path(snapshots_dir or ROOT / "snapshots")
    out_root = Path(out_root or ROOT / "report" / "out")
    evidence_root = Path(evidence_root or ROOT / "evidence" / "raw")

    results_path = results_dir / f"{date}.json"
    if not results_path.exists():
        raise FileNotFoundError(f"results file not found: {results_path}")
    doc = json.loads(results_path.read_text(encoding="utf-8"))
    run_dir = evidence_root / date
    summary = doc.get("summary", {})
    results = doc.get("results", [])

    snapshots = load_snapshots(snapshots_dir)
    snapshots_by_date = {s.get("snapshot_date"): s for s in snapshots if s.get("snapshot_date")}
    if date not in snapshots_by_date:
        # Build an in-memory projection so a report can be rendered before snapshots are written.
        snapshots_by_date[date] = {
            "snapshot_date": date,
            "summary": summary,
            "controls": [
                {"control_id": r["control_id"], "status": r["status"], "severity": r["severity"]}
                for r in results
            ],
        }
    ordered_snapshots = [snapshots_by_date[d] for d in sorted(snapshots_by_date)]
    prev = None
    earlier = [d for d in sorted(snapshots_by_date) if d < date]
    if earlier:
        prev = snapshots_by_date[earlier[-1]]
    change = diff_snapshots(snapshots_by_date[date], prev)
    change["new_high_or_critical_list"] = [
        f for f in change.get("new_failures", []) if f.get("severity") in ("high", "critical")
    ]
    period_diff = None
    if len(ordered_snapshots) >= 2:
        period_diff = diff_snapshots(ordered_snapshots[-1], ordered_snapshots[-2])

    trend = []
    for snap in ordered_snapshots:
        s = snap.get("summary") or {}
        trend.append(
            {
                "snapshot_date": snap.get("snapshot_date"),
                "applicable": s.get("applicable", 0),
                "pass": s.get("pass", 0),
                "partial": s.get("partial", 0),
                "fail": s.get("fail", 0),
                "na": s.get("na", 0),
                "error": s.get("error", 0),
                "score_pct": s.get("score_pct"),
                "critical_fails": s.get("critical_fails", 0),
            }
        )

    # Defence in depth: the runner stores sanitised evidence, but scrub any
    # secret-like strings from result rows again before rendering so a stray
    # value can never be published in the report.
    results = sanitize(results)
    gap_register = sanitize(doc.get("gap_register", []))
    scorecards_raw = sanitize(doc.get("scorecards", []))
    framework_raw = sanitize(doc.get("by_framework", []))
    sources = _evidence_sources(doc, run_dir)
    # Attach bar widths to scorecards without mutating the results document.
    scorecards = []
    for card in scorecards_raw:
        card = dict(card)
        card["bar"] = _bar(card.get("summary", {}))
        scorecards.append(card)
    framework_cards = []
    for fw in framework_raw:
        fw = dict(fw)
        fw["bar"] = _bar(fw.get("summary", {}))
        framework_cards.append(fw)
    matrix = []
    by_fw: dict[str, list[dict]] = {}
    for r in results:
        by_fw.setdefault(r.get("framework", "Unknown"), []).append(r)
    for fw in framework_raw:
        name = fw["framework"]
        matrix.append(
            {
                "framework": name,
                "summary": fw["summary"],
                "rows": sorted(by_fw.get(name, []), key=lambda r: r["control_id"]),
            }
        )

    gaps = sorted(
        gap_register,
        key=lambda r: (
            0 if r["status"] == "fail" else 1,
            {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(r["severity"], 9),
            r["control_id"],
        ),
    )
    for g in gaps:
        for field in ("owner", "remediation", "evidence_ref"):
            if not str(g.get(field) or "").strip():
                raise ValueError(f"gap {g.get('control_id')} is missing required field {field!r}")

    manual_open = sum(1 for r in results if r.get("manual") and r.get("status") == "na")
    window = f"single snapshot {date} (no multi-day window); evidence collected at run time"
    if len(trend) >= 2:
        window = f"{trend[0]['snapshot_date']} → {trend[-1]['snapshot_date']} ({len(trend)} snapshots)"

    report = {
        "title": f"GRC Readiness Report — {date}",
        "date": date,
        "run_id": doc.get("run_id", ""),
        "window": window,
        "scope_statement": (
            f"Readiness assessment of the configured environment — not an audit opinion. "
            f"{summary.get('total', len(results))} controls across ISO/IEC 27001:2022, SOC 2 TSC, "
            f"India DPDP Act 2023 and NIST CSF 2.0."
        ),
        "disclaimer": (
            "Readiness and gap assessment only. Not an audit, certification or legal advice. "
            + (
                "Source data is clearly labelled offline fixture data; no live account was connected."
                if doc.get("is_fixture_run")
                else "Source data comes from the collected evidence bundle for this date."
            )
        ),
        "is_fixture_run": bool(doc.get("is_fixture_run")),
        "fixture_profile": _fixture_profile(sources, run_dir) if doc.get("is_fixture_run") else "",
    }

    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(["html"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["anchor"] = _anchor
    env.filters["evidence_href"] = _evidence_href
    env.filters["status_label"] = lambda s: STATUS_LABEL.get(s, str(s).title())
    env.filters["status_icon"] = lambda s: STATUS_ICON.get(s, "?")

    css = ASSET_CSS.read_text(encoding="utf-8")
    mapping_path = Path(policy_csv) if policy_csv else None
    template = env.get_template("base.html")
    rendered = template.render(
        css=css,
        report=report,
        summary=summary,
        top_findings=_top_findings(gaps),
        framework_cards=framework_cards,
        scorecards=scorecards,
        gaps=gaps,
        gap_history=_gap_history(ordered_snapshots, date),
        matrix=matrix,
        evidence_sources=sources,
        trend=trend,
        trend_svg=_trend_svg(trend),
        change=change,
        period_diff=period_diff,
        manual_open=manual_open,
        policy_mapping=_load_policy_mapping(mapping_path) if mapping_path else None,
    )
    out_dir = out_root / date
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "index.html"
    out_path.write_text(rendered, encoding="utf-8")
    return out_path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build the static HTML readiness report")
    ap.add_argument("--date", required=True, help="Snapshot date YYYY-MM-DD")
    ap.add_argument("--results-dir", default=None)
    ap.add_argument("--snapshots-dir", default=None)
    ap.add_argument("--out-root", default=None)
    ap.add_argument("--evidence-root", default=None)
    ap.add_argument("--include-policy-mapping", nargs="?", const="", default=None,
                    help="Path to policy mapping CSV (default report/out/<date>/policy_mapping_suggestions.csv)")
    args = ap.parse_args(argv)
    policy_csv = args.include_policy_mapping
    if policy_csv == "":
        policy_csv = str(ROOT / "report" / "out" / args.date / "policy_mapping_suggestions.csv")
    try:
        path = build_report(
            args.date,
            results_dir=args.results_dir,
            snapshots_dir=args.snapshots_dir,
            out_root=args.out_root,
            evidence_root=args.evidence_root,
            policy_csv=policy_csv,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"report error: {exc}", file=sys.stderr)
        return 1
    print(f"report: {path.relative_to(ROOT) if path.is_relative_to(ROOT) else path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
