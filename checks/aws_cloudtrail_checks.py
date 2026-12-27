"""AWS CloudTrail checks."""
from __future__ import annotations

from .registry import check


def _trails(ev: dict) -> list[dict]:
    return ev.get("aws_cloudtrail", {}).get("data", {}).get("trails", [])


@check("aws_cloudtrail.logging_active")
def logging_active(ev: dict, params: dict) -> dict:
    trails = _trails(ev)
    if not trails:
        return {"status": "fail", "reason": "no CloudTrail trail configured"}
    active = [t for t in trails if t.get("is_logging")]
    if not active:
        return {"status": "fail", "reason": "no trail is currently logging", "details": {"trails": len(trails)}}
    if len(active) < len(trails):
        return {"status": "partial", "reason": f"{len(active)} of {len(trails)} trails are logging"}
    return {"status": "pass", "reason": f"all {len(trails)} trail(s) are logging"}


@check("aws_cloudtrail.multi_region_enabled")
def multi_region_enabled(ev: dict, params: dict) -> dict:
    trails = _trails(ev)
    if not trails:
        return {"status": "fail", "reason": "no CloudTrail trail configured"}
    active = [t for t in trails if t.get("is_logging")]
    if not active:
        return {"status": "fail", "reason": "no logging trail to evaluate multi-region"}
    multi = [t for t in active if t.get("is_multi_region")]
    if not multi:
        return {"status": "fail", "reason": "logging trail is not multi-region"}
    return {"status": "pass", "reason": "a multi-region logging trail is active"}


@check("aws_cloudtrail.log_validation")
def log_validation(ev: dict, params: dict) -> dict:
    trails = _trails(ev)
    if not trails:
        return {"status": "fail", "reason": "no CloudTrail trail configured"}
    active = [t for t in trails if t.get("is_logging")]
    if not active:
        return {"status": "fail", "reason": "no logging trail to evaluate validation"}
    valid = [t for t in active if t.get("log_file_validation")]
    if not valid:
        return {"status": "fail", "reason": "log file validation is disabled on the logging trail"}
    return {"status": "pass", "reason": "log file validation is enabled"}


@check("aws_cloudtrail.immutable_storage")
def immutable_storage(ev: dict, params: dict) -> dict:
    trails = _trails(ev)
    if not trails:
        return {"status": "fail", "reason": "no CloudTrail trail configured"}
    active = [t for t in trails if t.get("is_logging")]
    if not active:
        return {"status": "fail", "reason": "no logging trail to evaluate log storage"}
    good = [
        t
        for t in active
        if t.get("log_file_validation") and t.get("cloudwatch_logs_arn_set") and not t.get("s3_bucket_public")
    ]
    if not good:
        return {
            "status": "partial",
            "reason": "trail lacks log validation, CloudWatch delivery, or exposes bucket publicly",
            "details": {"trails": len(active)},
        }
    return {"status": "pass", "reason": "trail integrity validation and protected storage delivered"}


@check("aws_cloudtrail.organization_trail")
def organization_trail(ev: dict, params: dict) -> dict:
    trails = _trails(ev)
    if not trails:
        return {"status": "fail", "reason": "no CloudTrail trail configured"}
    if any(t.get("is_organization_trail") for t in trails):
        return {"status": "pass", "reason": "an organization-wide trail is configured"}
    return {"status": "partial", "reason": "no organization trail; single-account coverage only"}


@check("aws_cloudtrail.management_events")
def management_events(ev: dict, params: dict) -> dict:
    trails = _trails(ev)
    if not trails:
        return {"status": "fail", "reason": "no CloudTrail trail configured"}
    active = [t for t in trails if t.get("is_logging")]
    if not active:
        return {"status": "fail", "reason": "no logging trail to evaluate event selectors"}
    if any(t.get("selectors_include_read_events") for t in active):
        return {"status": "pass", "reason": "management events are recorded"}
    return {"status": "fail", "reason": "no evidence that management events are recorded"}
