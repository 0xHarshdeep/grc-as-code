"""AWS GuardDuty detector connector (optional source)."""
from __future__ import annotations

import json
from pathlib import Path

from .base import Connector, hash_id

CALLS = ["guardduty:ListDetectors", "guardduty:GetDetector", "guardduty:ListFindings"]


class AwsGuardDuty(Connector):
    name = "aws_guardduty"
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

        gd = boto3.client("guardduty")
        region = boto3.session.Session().region_name or "us-east-1"
        self.record_call("guardduty:ListDetectors")
        detectors = []
        for det_id in gd.list_detectors().get("DetectorIds", []):
            self.record_call("guardduty:GetDetector")
            det = gd.get_detector(DetectorId=det_id)
            self.record_call("guardduty:ListFindings")
            findings = gd.list_findings(DetectorId=det_id, FindingCriteria={"Criterion": {"service.archived": {"Equals": ["false"]}}}).get("FindingIds", [])
            severities = {"high": 0, "medium": 0, "low": 0}
            for i in range(0, len(findings), 50):
                batch = gd.get_findings(DetectorId=det_id, FindingIds=findings[i : i + 50]).get("Findings", [])
                for f in batch:
                    sev = f.get("Severity", 0)
                    if sev >= 7:
                        severities["high"] += 1
                    elif sev >= 4:
                        severities["medium"] += 1
                    else:
                        severities["low"] += 1
            detectors.append(
                {
                    "id_hash": hash_id(det_id),
                    "status": det.get("Status", "DISABLED"),
                    "region": region,
                    "finding_counts": severities,
                }
            )
        return self.build_document({"account_id": "", "region": region, "data": {"detectors": detectors}})
