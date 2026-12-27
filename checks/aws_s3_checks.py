"""AWS S3 checks."""
from __future__ import annotations

from .registry import check


def _buckets(ev: dict) -> list[dict]:
    return ev.get("aws_s3", {}).get("data", {}).get("buckets", [])


@check("aws_s3.bucket_public_access_blocked")
def bucket_public_access_blocked(ev: dict, params: dict) -> dict:
    buckets = _buckets(ev)
    if not buckets:
        return {"status": "na", "reason": "no S3 buckets found"}
    required = ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]
    bad = []
    for b in buckets:
        pab = b.get("public_access_block", {})
        missing = [k for k in required if not pab.get(k)]
        if missing:
            bad.append(f"{b['name_hash']}:{','.join(missing)}")
    if bad:
        return {
            "status": "fail",
            "reason": f"{len(bad)} bucket(s) missing public access block settings",
            "details": {"violations": bad, "checked": len(buckets)},
        }
    return {"status": "pass", "reason": f"all {len(buckets)} bucket(s) block public access", "details": {"checked": len(buckets)}}


@check("aws_s3.default_encryption")
def default_encryption(ev: dict, params: dict) -> dict:
    buckets = _buckets(ev)
    if not buckets:
        return {"status": "na", "reason": "no S3 buckets found"}
    bad = [b["name_hash"] for b in buckets if not (b.get("encryption") or {}).get("algorithm")]
    if bad:
        return {"status": "fail", "reason": f"{len(bad)} bucket(s) without default encryption", "details": {"violations": bad}}
    return {"status": "pass", "reason": f"all {len(buckets)} bucket(s) have default encryption"}


@check("aws_s3.versioning_enabled")
def versioning_enabled(ev: dict, params: dict) -> dict:
    buckets = _buckets(ev)
    if not buckets:
        return {"status": "na", "reason": "no S3 buckets found"}
    bad = [b["name_hash"] for b in buckets if b.get("versioning") != "Enabled"]
    if not bad:
        return {"status": "pass", "reason": f"all {len(buckets)} bucket(s) have versioning enabled"}
    if len(bad) == len(buckets):
        return {"status": "fail", "reason": "no bucket has versioning enabled", "details": {"violations": bad}}
    return {"status": "partial", "reason": f"{len(bad)} of {len(buckets)} bucket(s) lack versioning", "details": {"violations": bad}}


@check("aws_s3.tls_only_policy")
def tls_only_policy(ev: dict, params: dict) -> dict:
    buckets = _buckets(ev)
    if not buckets:
        return {"status": "na", "reason": "no S3 buckets found"}
    bad = [b["name_hash"] for b in buckets if not b.get("policy_denies_insecure_transport")]
    if bad:
        return {"status": "fail", "reason": f"{len(bad)} bucket(s) lack a TLS-only bucket policy", "details": {"violations": bad}}
    return {"status": "pass", "reason": f"all {len(buckets)} bucket(s) deny insecure transport"}


@check("aws_s3.no_public_acl")
def no_public_acl(ev: dict, params: dict) -> dict:
    buckets = _buckets(ev)
    if not buckets:
        return {"status": "na", "reason": "no S3 buckets found"}
    bad = [b["name_hash"] for b in buckets if b.get("acl_public")]
    if bad:
        return {"status": "fail", "reason": f"{len(bad)} bucket(s) grant public ACL access", "details": {"violations": bad}}
    return {"status": "pass", "reason": "no bucket grants public ACL access"}


@check("aws_s3.kms_encryption")
def kms_encryption(ev: dict, params: dict) -> dict:
    buckets = _buckets(ev)
    if not buckets:
        return {"status": "na", "reason": "no S3 buckets found"}
    unencrypted = [b["name_hash"] for b in buckets if not (b.get("encryption") or {}).get("algorithm")]
    if unencrypted:
        return {"status": "fail", "reason": f"{len(unencrypted)} bucket(s) have no encryption configured", "details": {"violations": unencrypted}}
    kms = [b for b in buckets if (b.get("encryption") or {}).get("kms_key")]
    if len(kms) == len(buckets):
        return {"status": "pass", "reason": "all buckets use KMS-managed encryption keys"}
    return {"status": "partial", "reason": f"{len(kms)} of {len(buckets)} buckets use KMS keys; rest use S3-managed keys"}


@check("aws_s3.bucket_count_expected")
def bucket_count_expected(ev: dict, params: dict) -> dict:
    buckets = _buckets(ev)
    if not buckets:
        return {"status": "na", "reason": "no S3 buckets found"}
    max_buckets = int(params.get("max_buckets", 50))
    if len(buckets) > max_buckets:
        return {"status": "fail", "reason": f"{len(buckets)} buckets exceed inventory cap of {max_buckets}; review unapproved storage", "details": {"count": len(buckets), "max_buckets": max_buckets}}
    return {"status": "pass", "reason": f"{len(buckets)} bucket(s) discovered and inventoried", "details": {"count": len(buckets)}}
