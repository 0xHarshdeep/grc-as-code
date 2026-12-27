"""Evaluate every catalogue control against a bundle of evidence files."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from .catalogue import load_catalogue
from .models import Control, FRAMEWORKS
from .scoring import summarize, by_theme, by_framework, gap_register

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_EVIDENCE_DIR = ROOT / "evidence" / "raw"
DEFAULT_RESULTS_DIR = ROOT / "results"


def _parse_ts(value: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def load_evidence_bundle(evidence_dir: Path) -> tuple[dict, dict, dict]:
    """Return (evidence by source, sha256 by source, collected_at by source)."""
    bundle: dict = {}
    hashes: dict = {}
    collected: dict = {}
    if not evidence_dir.exists():
        return bundle, hashes, collected
    for path in sorted(evidence_dir.glob("*.json")):
        raw = path.read_bytes()
        doc = json.loads(raw.decode("utf-8"))
        source = doc.get("source") or path.stem
        bundle[source] = doc
        hashes[source] = "sha256:" + hashlib.sha256(raw).hexdigest()
        collected[source] = doc.get("collected_at", "")
    return bundle, hashes, collected


def evidence_freshness_ok(collected_at: str, now: datetime, max_age_hours: float) -> tuple[bool, float | None]:
    ts = _parse_ts(collected_at)
    if ts is None:
        return True, None
    age_h = (now - ts).total_seconds() / 3600.0
    return age_h <= max_age_hours, round(age_h, 1)


def run_controls(controls: list[Control], evidence: dict, evidence_dir: Path, date: str) -> list[dict]:
    from checks.registry import REGISTRY

    results = []
    now = datetime.now(timezone.utc)
    for ctl in controls:
        source = ctl.evidence_source
        ev_doc = evidence.get(source)
        check_name = "manual.evidence_required" if ctl.manual else ctl.check
        check_fn = REGISTRY.get(check_name)
        evidence_ref = f"evidence/raw/{date}/{source}.json"
        if ctl.manual:
            pass
        elif ev_doc is None:
            ev_doc = None

        if check_fn is None:
            out = {"status": "error", "reason": f"check {check_name!r} not registered"}
        elif not ctl.manual and ev_doc is None:
            out = {
                "status": "error",
                "reason": f"evidence source {source!r} not collected (evidence gap)",
            }
        else:
            try:
                out = check_fn(evidence, ctl.params or {})
            except Exception as exc:  # a broken check is an error, never a pass
                out = {"status": "error", "reason": f"check raised {type(exc).__name__}: {exc}"}

        status = out.get("status", "error")
        if status not in ("pass", "fail", "partial", "na", "error"):
            status = "error"
            out["reason"] = f"invalid status from check: {out.get('status')!r}"

        collected_at = (ev_doc or {}).get("collected_at", "") if not ctl.manual else ""
        stale = False
        age_hours = None
        if not ctl.manual and status in ("pass", "partial", "fail") and collected_at:
            fresh, age_hours = evidence_freshness_ok(collected_at, now, ctl.params.get("max_age_hours", 26))
            if not fresh:
                stale = True
                if status == "pass":
                    status = "partial"
                out["reason"] = f"{out.get('reason', '')} (stale evidence: {age_hours}h old)".strip()

        sha = hashlib.sha256(evidence_dir.joinpath(f"{source}.json").read_bytes()).hexdigest() if (evidence_dir / f"{source}.json").exists() else ""
        results.append(
            {
                "control_id": ctl.id,
                "framework": ctl.framework,
                "ref": ctl.ref,
                "theme": ctl.theme,
                "title": ctl.title,
                "intent": ctl.intent,
                "status": status,
                "severity": ctl.severity,
                "owner": ctl.owner,
                "reason": out.get("reason", ""),
                "details": out.get("details", {}),
                "evidence_ref": evidence_ref if not ctl.manual else "manual_evidence/",
                "evidence_sha256": sha,
                "evidence_collected_at": collected_at,
                "stale": stale,
                "evidence_age_hours": age_hours,
                "remediation": ctl.remediation,
                "checked_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
                "check_name": check_name if not ctl.manual else None,
                "manual": ctl.manual,
                "crosswalk": ctl.crosswalk,
                "is_fixture": bool((ev_doc or {}).get("is_fixture", False)),
            }
        )
    return results


def evaluate(date: str, evidence_root: str | Path | None = None, results_dir: str | Path | None = None) -> dict:
    evidence_dir = Path(evidence_root or DEFAULT_EVIDENCE_DIR) / date
    out_dir = Path(results_dir or DEFAULT_RESULTS_DIR)
    controls = load_catalogue(check_registry=True)
    evidence, hashes, collected = load_evidence_bundle(evidence_dir)
    results = run_controls(controls, evidence, evidence_dir, date)

    # Join snapshot sources for fidelity
    run_id = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    doc = {
        "run_id": run_id,
        "snapshot_date": date,
        "evidence_hashes": hashes,
        "evidence_collected_at": collected,
        "is_fixture_run": any(doc_ev.get("is_fixture") for doc_ev in evidence.values()),
        "summary": summarize(results),
        "by_framework": by_framework(results),
        "scorecards": by_theme(results),
        "gap_register": gap_register(results),
        "results": results,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"{date}.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return doc


def main() -> None:
    import argparse

    ap = argparse.ArgumentParser(description="Evaluate controls against collected evidence")
    ap.add_argument("--date", required=True, help="Snapshot date YYYY-MM-DD")
    ap.add_argument("--evidence-dir", default=None)
    ap.add_argument("--results-dir", default=None)
    args = ap.parse_args()
    doc = evaluate(args.date, args.evidence_dir, args.results_dir)
    s = doc["summary"]
    print(
        f"{args.date}: total={s['total']} pass={s['pass']} partial={s['partial']} "
        f"fail={s['fail']} na={s['na']} error={s['error']} score={s['score_pct']}%"
        f" critical_fails={s['critical_fails']} high_fails={s['high_fails']}"
    )


if __name__ == "__main__":
    main()
