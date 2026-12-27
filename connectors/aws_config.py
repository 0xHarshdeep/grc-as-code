"""AWS Config recorder and rule compliance connector (optional source)."""
from __future__ import annotations

import json
from pathlib import Path

from .base import Connector, hash_id

CALLS = [
    "config:DescribeConfigurationRecorders",
    "config:DescribeConfigurationRecorderStatus",
    "config:DescribeConfigRules",
    "config:DescribeComplianceByConfigRule",
]


class AwsConfig(Connector):
    name = "aws_config"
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

        cfg = boto3.client("config")
        region = boto3.session.Session().region_name or "us-east-1"
        self.record_call("config:DescribeConfigurationRecorders")
        recorders_raw = cfg.describe_configuration_recorders().get("ConfigurationRecorders", [])
        self.record_call("config:DescribeConfigurationRecorderStatus")
        statuses = cfg.describe_configuration_recorder_status().get("ConfigurationRecordersStatus", [])
        recording = {s.get("name"): s.get("recording") for s in statuses}
        recorders = [
            {
                "name_hash": hash_id(r.get("name", "")),
                "all_supported": bool(r.get("recordingGroup", {}).get("allSupported")),
                "include_global_resources": bool(r.get("recordingGroup", {}).get("includeGlobalResourceTypes")),
                "recording": bool(recording.get(r.get("name"))),
            }
            for r in recorders_raw
        ]
        self.record_call("config:DescribeConfigRules")
        rules_raw = cfg.describe_config_rules().get("ConfigRules", [])
        rules = []
        for r in rules_raw[:50]:
            rules.append({"name_hash": hash_id(r.get("ConfigRuleName", "")), "compliance_type": r.get("ComplianceType", "NOT_APPLICABLE")})
        return self.build_document({"account_id": "", "region": region, "data": {"recorders": recorders, "rules": rules}})
