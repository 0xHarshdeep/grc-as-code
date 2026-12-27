"""Dataclasses shared by the catalogue loader, checks and runner."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


SEVERITIES = ("critical", "high", "medium", "low")
FRAMEWORKS = ("ISO27001:2022", "SOC2:TSC", "DPDP:2023", "NIST:CSF2.0")


@dataclass(frozen=True)
class Control:
    id: str
    framework: str
    ref: str
    title: str
    intent: str
    theme: str
    severity: str
    owner: str
    check: str | None
    manual: bool
    evidence_source: str
    remediation: str
    params: dict = field(default_factory=dict)
    crosswalk: list[str] = field(default_factory=list)
    version_added: str = ""
    last_reviewed: str = ""

    @classmethod
    def from_dict(cls, raw: dict) -> "Control":
        return cls(
            id=raw["id"],
            framework=raw["framework"],
            ref=raw["ref"],
            title=raw["title"],
            intent=raw["intent"].strip() if isinstance(raw["intent"], str) else raw["intent"],
            theme=raw["theme"],
            severity=raw["severity"],
            owner=raw["owner"],
            check=raw.get("check"),
            manual=bool(raw.get("manual", False)),
            evidence_source=raw["evidence_source"],
            remediation=raw["remediation"].strip() if isinstance(raw["remediation"], str) else raw["remediation"],
            params=raw.get("params") or {},
            crosswalk=list(raw.get("crosswalk") or []),
            version_added=raw.get("version_added", ""),
            last_reviewed=raw.get("last_reviewed", ""),
        )

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CheckResult:
    status: str  # pass | fail | partial | na | error
    reason: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    evidence_ref: str | None = None

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "reason": self.reason,
            "details": self.details,
        }
