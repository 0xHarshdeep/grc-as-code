"""AWS S3 bucket configuration connector (read-only metadata only)."""
from __future__ import annotations

import json
from pathlib import Path

from .base import Connector, hash_id

CALLS = [
    "s3:ListAllMyBuckets",
    "s3:GetBucketPublicAccessBlock",
    "s3:GetEncryptionConfiguration",
    "s3:GetBucketVersioning",
    "s3:GetBucketPolicy",
    "s3:GetBucketAcl",
]


class AwsS3(Connector):
    name = "aws_s3"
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
        from botocore.exceptions import ClientError

        s3 = boto3.client("s3")
        self.record_call("s3:ListAllMyBuckets")
        buckets = []
        for b in s3.list_buckets().get("Buckets", []):
            name = b["Name"]
            pab = {}
            try:
                self.record_call("s3:GetBucketPublicAccessBlock")
                pab = s3.get_public_access_block(Bucket=name).get("PublicAccessBlockConfiguration", {})
            except ClientError:
                pab = {}
            enc = {}
            try:
                self.record_call("s3:GetEncryptionConfiguration")
                enc = s3.get_bucket_encryption(Bucket=name).get("ServerSideEncryptionConfiguration", {})
                enc = (enc.get("Rules") or [{}])[0]
            except ClientError:
                enc = {}
            self.record_call("s3:GetBucketVersioning")
            versioning = s3.get_bucket_versioning(Bucket=name).get("Status", "Unversioned")
            policy = None
            try:
                self.record_call("s3:GetBucketPolicy")
                policy = s3.get_bucket_policy(Bucket=name).get("Policy")
            except ClientError:
                policy = None
            acl_public = False
            try:
                self.record_call("s3:GetBucketAcl")
                acl = s3.get_bucket_acl(Bucket=name)
                for grant in acl.get("Grants", []):
                    uri = grant.get("Grantee", {}).get("URI", "")
                    if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                        acl_public = True
            except ClientError:
                pass

            algorithm = None
            kms_key = None
            if enc:
                algorithm = enc.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm")
                kms_key = enc.get("ApplyServerSideEncryptionByDefault", {}).get("KMSMasterKeyID")
            tls_only = bool(policy and "aws:SecureTransport" in policy and '"false"' in policy.replace(" ", ""))
            buckets.append(
                {
                    "name_hash": hash_id(name),
                    "public_access_block": {
                        "block_public_acls": bool(pab.get("BlockPublicAcls")),
                        "block_public_policy": bool(pab.get("BlockPublicPolicy")),
                        "ignore_public_acls": bool(pab.get("IgnorePublicAcls")),
                        "restrict_public_buckets": bool(pab.get("RestrictPublicBuckets")),
                    },
                    "encryption": {"algorithm": algorithm, "kms_key": bool(kms_key)},
                    "versioning": versioning,
                    "policy_denies_insecure_transport": tls_only,
                    "acl_public": acl_public,
                }
            )
        return self.build_document({"account_id": "", "region": boto3.session.Session().region_name or "us-east-1", "data": {"buckets": buckets}})
