"""AWS IAM read-only connector.

Live mode uses boto3 with read-only credentials. Offline mode loads a fixture
JSON file with the same `data` shape so checks can be exercised without an AWS
account. Only configuration metadata is collected: no policy bodies with
secrets, no credentials.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .base import Connector, FixtureConnector, hash_id

CALLS = [
    "sts:GetCallerIdentity",
    "iam:ListUsers",
    "iam:ListMFADevices",
    "iam:ListAccessKeys",
    "iam:ListAttachedUserPolicies",
    "iam:ListRoles",
    "iam:GetAccountSummary",
    "iam:GetAccountPasswordPolicy",
]


class AwsIAM(Connector):
    name = "aws_iam"
    api_version = "boto3"

    def __init__(self, fixture_path: str | Path | None = None):
        super().__init__()
        self.fixture_path = Path(fixture_path) if fixture_path else None

    def collect(self) -> dict:
        if self.fixture_path:
            return self._collect_fixture()
        return self._collect_live()

    def _collect_fixture(self) -> dict:
        raw = json.loads(self.fixture_path.read_text(encoding="utf-8"))
        for call in raw.get("calls", CALLS):
            self.record_call(call)
        doc = self.build_document(raw, raw.get("account_id", "fixture-account"), raw.get("region", "ap-south-1"))
        doc["is_fixture"] = True
        doc["fixture_note"] = "Sample fixture data; not live AWS evidence."
        return doc

    def _collect_live(self) -> dict:
        import boto3

        iam = boto3.client("iam")
        sts = boto3.client("sts")
        self.record_call("sts:GetCallerIdentity")
        identity = sts.get_caller_identity()
        account = identity["Account"]

        users = []
        self.record_call("iam:ListUsers")
        for u in iam.list_users().get("Users", []):
            uname = u["UserName"]
            self.record_call("iam:ListMFADevices")
            mfa = iam.list_mfa_devices(UserName=uname).get("MFADevices", [])
            self.record_call("iam:ListAccessKeys")
            keys = iam.list_access_keys(UserName=uname).get("AccessKeyMetadata", [])
            self.record_call("iam:ListAttachedUserPolicies")
            attached = iam.list_attached_user_policies(UserName=uname).get("AttachedPolicies", [])
            now = datetime.now(timezone.utc)
            last_used_days = None
            if u.get("PasswordLastUsed"):
                last_used_days = (now - u["PasswordLastUsed"]).days
            users.append(
                {
                    "id_hash": hash_id(u["UserId"]),
                    "mfa_enabled": len(mfa) > 0,
                    "console_access": bool(u.get("PasswordLastUsed")) or u.get("LoginProfile") is not None,
                    "is_admin": any(p["PolicyName"] == "AdministratorAccess" for p in attached),
                    "last_activity_days": last_used_days
                    if last_used_days is not None
                    else min([(now - k["CreateDate"]).days for k in keys], default=0),
                    "access_keys": [
                        {
                            "age_days": (now - k["CreateDate"]).days,
                            "status": k["Status"],
                        }
                        for k in keys
                    ],
                }
            )

        roles = []
        self.record_call("iam:ListRoles")
        for r in iam.list_roles().get("Roles", []):
            trust = r.get("AssumeRolePolicyDocument", {})
            principals = [
                stmt.get("Principal") for stmt in trust.get("Statement", []) if isinstance(stmt, dict)
            ]
            roles.append(
                {
                    "id_hash": hash_id(r["RoleId"]),
                    "has_wildcard_admin": "AdministratorAccess" in r["RoleName"]
                    or any("" == str(p) or p == "*" for p in principals),
                    "trust_principal_count": len(principals),
                }
            )

        policy = {}
        try:
            self.record_call("iam:GetAccountPasswordPolicy")
            policy = iam.get_account_password_policy().get("PasswordPolicy", {})
        except iam.exceptions.NoSuchEntityException:
            policy = {}

        summary = {}
        self.record_call("iam:GetAccountSummary")
        summary = iam.get_account_summary().get("SummaryMap", {})

        return self.build_document(
            {
                "account_id": account,
                "region": boto3.session.Session().region_name or "us-east-1",
                "data": {
                    "users": users,
                    "roles": roles,
                    "root_mfa_enabled": bool(summary.get("AccountMFAEnabled")),
                    "root_access_keys_present": (
                        bool(summary.get("AccountAccessKeysPresent"))
                    ),
                    "password_policy": {
                        "configured": bool(policy),
                        "min_length": policy.get("MinimumPasswordLength", 0),
                        "reuse_prevention": policy.get("PasswordReusePrevention", 0),
                        "max_age_days": policy.get("MaxPasswordAge", 0),
                        "require_symbols": policy.get("RequireSymbols", False),
                        "require_numbers": policy.get("RequireNumbers", False),
                        "require_uppercase": policy.get("RequireUppercaseCharacters", False),
                        "require_lowercase": policy.get("RequireLowercaseCharacters", False),
                    },
                },
            },
            account,
            boto3.session.Session().region_name or "us-east-1",
        )


def fixture_connector(path: str | Path) -> FixtureConnector:
    return FixtureConnector("aws_iam", path, CALLS)
