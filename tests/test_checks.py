"""Check function contracts: pure, no false pass on empty evidence, pass/fail edges."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

import checks  # noqa: F401
from checks.registry import REGISTRY

FIXTURES = Path(__file__).parent / "fixtures"


def _load(path: Path) -> dict:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return {raw["source"] if "source" in raw else path.stem.replace("_clean", "").replace("_demo", ""): raw}


def _evidence(profile: str) -> dict:
    mapping = {
        "aws_iam": "aws_iam",
        "aws_s3": "aws_s3",
        "aws_cloudtrail": "aws_cloudtrail",
        "aws_guardduty": "aws_guardduty",
        "aws_config": "aws_config",
        "github_org": "github_org",
        "github_repo": "github_repo",
        "gws_admin": "gws",
        "m365_graph": "m365",
    }
    bundle = {}
    for source, stem in mapping.items():
        name = f"{stem}_{profile}.json"
        path = FIXTURES / profile / name
        if not path.exists() and profile == "demo":
            path = FIXTURES / "clean" / f"{stem}_clean.json"
        if path.exists():
            raw = json.loads(path.read_text(encoding="utf-8"))
            raw["source"] = source
            bundle[source] = raw
    return bundle


@pytest.mark.parametrize("name", sorted(REGISTRY))
def test_no_check_passes_on_empty_evidence(name):
    fn = REGISTRY[name]
    out = fn({}, {})
    assert out["status"] in ("pass", "fail", "partial", "na", "error")
    assert out["status"] != "pass", f"{name} falsely passed on empty evidence"
    assert isinstance(out.get("reason", ""), str)


def test_iam_mfa_check_clean_and_demo():
    fn = REGISTRY["aws_iam.users_mfa_enabled"]
    clean = fn(_evidence("clean"), {})
    assert clean["status"] == "pass"
    demo = fn(_evidence("demo"), {})
    assert demo["status"] == "fail"
    assert "4a2deb54a39b" in demo["details"]["violations"]


def test_iam_least_privilege_admin_clean_and_demo():
    fn = REGISTRY["aws_iam.least_privilege_admin"]
    assert fn(_evidence("clean"), {})["status"] == "pass"
    out = fn(_evidence("demo"), {})
    assert out["status"] == "fail"
    assert "bb82030dbc2b" in out["details"]["violations"]


def test_s3_checks_clean_and_demo():
    clean = _evidence("clean")
    demo = _evidence("demo")
    for name in ("aws_s3.default_encryption", "aws_s3.bucket_public_access_blocked", "aws_s3.tls_only_policy"):
        assert REGISTRY[name](clean, {})["status"] == "pass", name
        assert REGISTRY[name](demo, {})["status"] == "fail", name
    assert REGISTRY["aws_s3.versioning_enabled"](demo, {})["status"] == "partial"


def test_github_checks_clean_and_demo():
    clean = _evidence("clean")
    demo = _evidence("demo")
    assert REGISTRY["github.secret_scanning_enabled"](clean, {})["status"] == "pass"
    assert REGISTRY["github.secret_scanning_enabled"](demo, {})["status"] == "fail"
    assert REGISTRY["github.secret_alerts_no_open"](clean, {})["status"] == "pass"
    assert REGISTRY["github.secret_alerts_no_open"](demo, {})["status"] == "fail"
    assert REGISTRY["github.dependabot_no_critical_open"](demo, {})["details"]["open_critical"] == 2


def test_cloudtrail_gws_m365_clean_pass():
    clean = _evidence("clean")
    for name in (
        "aws_cloudtrail.logging_active",
        "aws_cloudtrail.multi_region_enabled",
        "aws_cloudtrail.log_validation",
        "gws.mfa_enrolled",
        "gws.admin_roles_least_privilege",
        "m365.mfa_registered",
        "m365.admin_roles_least_privilege",
    ):
        assert REGISTRY[name](clean, {})["status"] == "pass", name


def test_guardduty_config_missing_is_error_not_pass():
    assert REGISTRY["aws_guardduty.detector_enabled"]({}, {})["status"] == "error"
    assert REGISTRY["aws_config.recorder_enabled"]({}, {})["status"] == "error"


def test_manual_check_is_na():
    out = REGISTRY["manual.evidence_required"]({}, {})
    assert out["status"] == "na"
    assert out["reason"] == "manual evidence required"


def test_root_checks_require_evidence_fields():
    fn = REGISTRY["aws_iam.root_no_access_keys"]
    assert fn({}, {})["status"] == "error"
    assert fn({"aws_iam": {"data": {"root_access_keys_present": False}}}, {})["status"] == "pass"
    assert fn({"aws_iam": {"data": {"root_access_keys_present": True}}}, {})["status"] == "fail"
