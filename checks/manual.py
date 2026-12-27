"""Manual controls: honest `na`, never a pass without human evidence."""
from __future__ import annotations

from .registry import check


@check("manual.evidence_required")
def evidence_required(ev: dict, params: dict) -> dict:
    return {
        "status": "na",
        "reason": "manual evidence required",
        "details": {"manual_evidence_upload": "manual_evidence/"},
    }
