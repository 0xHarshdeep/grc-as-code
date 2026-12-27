"""Connector contract and evidence sanitisation.

Connectors are read-only: they fetch configuration metadata, never object
contents or personal data. Every raw evidence document carries provenance
(source, collected_at, calls) and is passed through sanitize() before write.
"""
from __future__ import annotations

import hashlib
import json
import re
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ACCESS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
ARN_RE = re.compile(r"\barn:aws[a-zA-Z\-]*:[^\s\"',}]+")
SENSITIVE_KEY_RE = re.compile(
    r"(secret|password|token|private_key|session_key|access_key_id|credential)", re.I
)
# 40-char base64-ish strings catch leaked AWS secret access keys.
LONG_SECRET_RE = re.compile(r"\b[A-Za-z0-9/+=]{40}\b")


def hash_id(value: str) -> str:
    """Stable 12-hex pseudonym so findings can be correlated without exposing ids."""
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:12]


def now_ist() -> str:
    try:
        from zoneinfo import ZoneInfo

        return datetime.now(ZoneInfo("Asia/Kolkata")).isoformat(timespec="seconds")
    except Exception:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sanitize(obj: Any, key: str = "") -> Any:
    """Recursively strip emails, access keys, ARNs and secret-looking strings.

    Only string leaves are redacted by key name: boolean/count metadata such as
    `secret_scanning_enabled` or `open_secret_alerts` and structured config
    such as `password_policy` are not secrets and must survive for checks.
    """
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if SENSITIVE_KEY_RE.search(str(k)) and isinstance(v, str):
                out[k] = "[REDACTED]"
            else:
                out[k] = sanitize(v, str(k))
        return out
    if isinstance(obj, list):
        return [sanitize(v, key) for v in obj]
    if isinstance(obj, str):
        s = ACCESS_KEY_RE.sub("[REDACTED_AWS_KEY]", obj)
        s = EMAIL_RE.sub(lambda m: f"user:{hash_id(m.group(0))}", s)
        s = ARN_RE.sub(lambda m: f"arn:redacted:{hash_id(m.group(0))}", s)
        s = LONG_SECRET_RE.sub("[REDACTED_LONG_SECRET]", s)
        return s
    return obj


class Connector(ABC):
    name: str = "base"
    api_version: str = "unknown"

    def __init__(self) -> None:
        self.calls: list[str] = []

    @abstractmethod
    def collect(self) -> dict:
        """Return {source, account_id, region, data} from read-only API calls."""

    def record_call(self, call: str) -> None:
        if call not in self.calls:
            self.calls.append(call)

    def build_document(self, payload: dict, account_id: str = "", region: str = "") -> dict:
        """Assemble the evidence envelope and sanitise the data block."""
        doc = {
            "source": self.name,
            "account_id": account_id or payload.get("account_id", ""),
            "region": region or payload.get("region", ""),
            "collected_at": now_ist(),
            "api_version": self.api_version,
            "calls": list(self.calls),
            "data": sanitize(payload.get("data", {})),
        }
        return doc

    def write_evidence(self, out_dir: str | Path, doc: dict | None = None) -> Path:
        if doc is None:
            doc = self.build_document(self.collect())
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        path = out / f"{self.name}.json"
        path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return path


class FixtureConnector:
    """Offline connector used for tests and the public demo run.

    Fixture data is sample data authored for this project, clearly labelled
    `is_fixture` in the evidence envelope. It is never presented as live
    account evidence.
    """

    def __init__(self, name: str, fixture_path: str | Path, calls: list[str] | None = None):
        self.name = name
        self.fixture_path = Path(fixture_path)
        self._calls = calls or []

    def build_document(self) -> dict:
        raw = json.loads(self.fixture_path.read_text(encoding="utf-8"))
        return {
            "source": self.name,
            "account_id": raw.get("account_id", "fixture-account"),
            "region": raw.get("region", "ap-south-1"),
            "collected_at": raw.get("collected_at") or now_ist(),
            "api_version": raw.get("api_version", "fixture"),
            "calls": raw.get("calls", self._calls),
            "is_fixture": True,
            "fixture_note": "Sample fixture data authored for offline verification; not live account evidence.",
            "data": sanitize(raw.get("data", {})),
        }

    def write_evidence(self, out_dir: str | Path, doc: dict | None = None) -> Path:
        if doc is None:
            doc = self.build_document()
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        path = out / f"{self.name}.json"
        path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return path
