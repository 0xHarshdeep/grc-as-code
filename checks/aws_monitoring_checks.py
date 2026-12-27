"""Optional AWS monitoring/configuration checks (GuardDuty and Config)."""
from __future__ import annotations

from .registry import check


@check("aws_guardduty.detector_enabled")
def detector_enabled(ev: dict, params: dict) -> dict:
    data = ev.get("aws_guardduty", {}).get("data")
    if data is None:
        return {"status": "error", "reason": "guardduty evidence not collected"}
    detectors = data.get("detectors", [])
    if not detectors:
        return {"status": "fail", "reason": "no GuardDuty detector configured"}
    enabled = [d for d in detectors if d.get("status") == "ENABLED"]
    if not enabled:
        return {"status": "fail", "reason": "GuardDuty detector exists but is disabled"}
    return {"status": "pass", "reason": f"{len(enabled)} GuardDuty detector(s) enabled"}


@check("aws_guardduty.no_open_high_findings")
def no_open_high_findings(ev: dict, params: dict) -> dict:
    data = ev.get("aws_guardduty", {}).get("data")
    if data is None:
        return {"status": "error", "reason": "guardduty evidence not collected"}
    detectors = data.get("detectors", [])
    if not detectors:
        return {"status": "na", "reason": "no GuardDuty detector configured"}
    high = sum(int((d.get("finding_counts") or {}).get("high", 0)) for d in detectors)
    if high > 0:
        return {"status": "fail", "reason": f"{high} open high-severity GuardDuty finding(s)", "details": {"high": high}}
    return {"status": "pass", "reason": "no open high-severity GuardDuty findings"}


@check("aws_config.recorder_enabled")
def recorder_enabled(ev: dict, params: dict) -> dict:
    data = ev.get("aws_config", {}).get("data")
    if data is None:
        return {"status": "error", "reason": "aws_config evidence not collected"}
    recorders = data.get("recorders", [])
    if not recorders:
        return {"status": "fail", "reason": "no AWS Config recorder configured"}
    recording = [r for r in recorders if r.get("recording") and r.get("all_supported")]
    if not recording:
        return {"status": "fail", "reason": "AWS Config recorder is not recording all supported resources"}
    return {"status": "pass", "reason": "AWS Config recorder is active and all-supported"}


@check("aws_config.required_rules_compliant")
def required_rules_compliant(ev: dict, params: dict) -> dict:
    data = ev.get("aws_config", {}).get("data")
    if data is None:
        return {"status": "error", "reason": "aws_config evidence not collected"}
    rules = data.get("rules", [])
    if not rules:
        return {"status": "na", "reason": "no AWS Config rules configured"}
    non_compliant = [r["name_hash"] for r in rules if r.get("compliance_type") not in ("COMPLIANT", "NOT_APPLICABLE")]
    if non_compliant:
        return {"status": "fail", "reason": f"{len(non_compliant)} AWS Config rule(s) not compliant", "details": {"violations": non_compliant}}
    return {"status": "pass", "reason": f"all {len(rules)} AWS Config rule(s) compliant"}
