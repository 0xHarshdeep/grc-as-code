#!/usr/bin/env python3
"""Offline demo collector.

Copies sample fixtures from tests/fixtures/<profile>/ into
evidence/raw/<date>/ as clearly labelled fixture evidence and records a call
log. This does NOT connect to AWS, GitHub, Google Workspace or Microsoft 365.

Profiles:
  clean  — every automated check passes (used for sanity)
  demo   — includes deliberately misconfigured resources for the
           "party trick" acceptance check (high-severity gaps appear)
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from connectors.base import hash_id, now_ist, sanitize
from connectors.aws_iam import AwsIAM, CALLS as IAM_CALLS
from connectors.aws_s3 import AwsS3, CALLS as S3_CALLS
from connectors.aws_cloudtrail import AwsCloudTrail, CALLS as CT_CALLS
from connectors.aws_guardduty import AwsGuardDuty
from connectors.aws_config import AwsConfig
from connectors.github_org import GitHubOrg
from connectors.github_repo import GitHubRepo
from connectors.gws_admin import GwsAdmin

FIXTURE_DIR = ROOT / "tests" / "fixtures"

# Map evidence source -> (fixture basename, connector class) for the demo profile.
DEMO_SOURCES = [
    ("aws_iam", "aws_iam_{profile}.json", AwsIAM),
    ("aws_s3", "aws_s3_{profile}.json", AwsS3),
    ("aws_cloudtrail", "aws_cloudtrail_{profile}.json", AwsCloudTrail),
    ("aws_guardduty", "aws_guardduty_clean.json", AwsGuardDuty),
    ("aws_config", "aws_config_clean.json", AwsConfig),
    ("github_org", "github_org_{profile}.json", GitHubOrg),
    ("github_repo", "github_repo_{profile}.json", GitHubRepo),
    ("gws_admin", "gws_{profile}.json", GwsAdmin),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--date", default="2026-12-27")
    ap.add_argument("--profile", choices=["clean", "demo"], default="demo")
    ap.add_argument("--out-root", default=str(ROOT / "evidence" / "raw"))
    args = ap.parse_args()

    out_dir = Path(args.out_root) / args.date
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for source, template, cls in DEMO_SOURCES:
        fname = template.format(profile=args.profile)
        path = FIXTURE_DIR / args.profile / fname
        if not path.exists():
            # Some sources only have clean fixtures.
            path = FIXTURE_DIR / "clean" / fname
            if not path.exists():
                path = FIXTURE_DIR / "clean" / template.replace("_{profile}.json", "_clean.json")
        raw = json.loads(path.read_text(encoding="utf-8"))
        doc = {
            "source": source,
            "account_id": raw.get("account_id", "fixture-account"),
            "region": raw.get("region", "ap-south-1"),
            "collected_at": now_ist(),
            "api_version": "fixture",
            "calls": raw.get("calls", []),
            "is_fixture": True,
            "fixture_profile": args.profile,
            "fixture_file": f"tests/fixtures/{args.profile}/{fname}",
            "fixture_note": (
                "SAMPLE FIXTURE DATA authored for offline verification. "
                "Not live AWS/GitHub/Workspace/M365 evidence; no account was connected."
            ),
            "data": sanitize(raw.get("data", {})),
        }
        dest = out_dir / f"{source}.json"
        dest.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        written.append(f"evidence/raw/{args.date}/{source}.json")

    print(f"demo_collect: wrote {len(written)} fixture evidence files under {out_dir} (profile={args.profile})")
    print("NOTE: offline fixture profile; no live account connected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
