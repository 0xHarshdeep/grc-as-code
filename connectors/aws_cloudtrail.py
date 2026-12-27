"""AWS CloudTrail trail configuration connector (read-only)."""
from __future__ import annotations

import json
from pathlib import Path

from .base import Connector, hash_id

CALLS = [
    "cloudtrail:DescribeTrails",
    "cloudtrail:GetTrailStatus",
    "cloudtrail:GetEventSelectors",
]


class AwsCloudTrail(Connector):
    name = "aws_cloudtrail"
    api_version = "boto3"

    def __init__(self, fixture_path: str | Path | None = None):
        super().__init__()
        self.fixture_path = Path(fixture_path) if fixture_path else None

    def collect(self) -> dict:
        if self.fixture_path:
            raw = json.loads(self.fixture_path.read_text(encoding="utf-8"))
            for call in raw.get("calls", CALLS):
                self.record_call(call)
            doc = self.build_document(raw)
            doc["is_fixture"] = True
            doc["fixture_note"] = "Sample fixture data; not live AWS evidence."
            return doc
        return self._collect_live()

    def _collect_live(self) -> dict:
        import boto3

        ct = boto3.client("cloudtrail")
        self.record_call("cloudtrail:DescribeTrails")
        trails_raw = ct.describe_trails(includeShadowTrails=False).get("trailList", [])
        trails = []
        for t in trails_raw:
            name = t["Name"]
            self.record_call("cloudtrail:GetTrailStatus")
            status = ct.get_trail_status(Name=t["TrailARN"])
            self.record_call("cloudtrail:GetEventSelectors")
            selectors = ct.get_event_selectors(TrailName=t["TrailARN"]).get("EventSelectors", [])
            trails.append(
                {
                    "name_hash": hash_id(name),
                    "home_region": t.get("HomeRegion"),
                    "is_multi_region": bool(t.get("IsMultiRegionTrail")),
                    "is_organization_trail": bool(t.get("IsOrganizationTrail")),
                    "log_file_validation": bool(t.get("LogFileValidationEnabled")),
                    "cloudwatch_logs_arn_set": bool(t.get("CloudWatchLogsLogGroupArn")),
                    "s3_bucket": hash_id(t.get("S3BucketName", "")),
                    "is_logging": bool(status.get("IsLogging")),
                    "selectors_include_read_events": any(
                        s.get("IncludeManagementEvents") or s.get("ReadWriteType", "All") in ("All", "ReadOnly")
                        for s in selectors
                    )
                    or bool(selectors),
                    "s3_bucket_public": False,
                }
            )
        return self.build_document(
            {
                "account_id": "",
                "region": boto3.session.Session().region_name or "us-east-1",
                "data": {
                    "trails": trails,
                    "any_trail_logging": any(t["is_logging"] for t in trails),
                },
            }
        )
