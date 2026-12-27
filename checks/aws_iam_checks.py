"""AWS IAM checks. Pure functions consuming the sanitised evidence envelope."""
from __future__ import annotations

from .registry import check


def _iam(ev: dict) -> dict:
    return ev.get("aws_iam", {}).get("data", {})


@check("aws_iam.users_mfa_enabled")
def users_mfa_enabled(ev: dict, params: dict) -> dict:
    users = [u for u in _iam(ev).get("users", []) if u.get("console_access")]
    if not users:
        return {"status": "na", "reason": "no console users found"}
    bad = [u["id_hash"] for u in users if not u.get("mfa_enabled")]
    if bad:
        return {
            "status": "fail",
            "reason": f"{len(bad)} console user(s) without MFA",
            "details": {"violations": bad, "checked": len(users)},
        }
    return {"status": "pass", "reason": f"all {len(users)} console user(s) have MFA", "details": {"checked": len(users)}}


@check("aws_iam.root_mfa_enabled")
def root_mfa_enabled(ev: dict, params: dict) -> dict:
    data = _iam(ev)
    if "root_mfa_enabled" not in data:
        return {"status": "error", "reason": "root MFA evidence missing"}
    if data["root_mfa_enabled"]:
        return {"status": "pass", "reason": "root account has MFA enabled"}
    return {
        "status": "fail",
        "reason": "root account does not have MFA enabled",
        "details": {"root_mfa_enabled": False},
    }


@check("aws_iam.root_no_access_keys")
def root_no_access_keys(ev: dict, params: dict) -> dict:
    data = _iam(ev)
    if "root_access_keys_present" not in data:
        return {"status": "error", "reason": "root access key evidence missing"}
    if data["root_access_keys_present"]:
        return {"status": "fail", "reason": "root account has active access keys"}
    return {"status": "pass", "reason": "root account has no access keys"}


@check("aws_iam.access_key_rotation")
def access_key_rotation(ev: dict, params: dict) -> dict:
    max_age = int(params.get("max_age_days", 90))
    users = _iam(ev).get("users", [])
    keys = [
        (u["id_hash"], k)
        for u in users
        for k in u.get("access_keys", [])
        if k.get("status") == "Active"
    ]
    if not keys:
        return {"status": "na", "reason": "no active IAM access keys"}
    old = [f"{uid}:{k.get('age_days')}d" for uid, k in keys if int(k.get("age_days", 0)) > max_age]
    if old:
        return {
            "status": "fail",
            "reason": f"{len(old)} active access key(s) older than {max_age} days",
            "details": {"violations": old, "checked": len(keys), "max_age_days": max_age},
        }
    return {"status": "pass", "reason": f"all {len(keys)} active access key(s) within {max_age} days", "details": {"checked": len(keys)}}


@check("aws_iam.single_access_key_per_user")
def single_access_key_per_user(ev: dict, params: dict) -> dict:
    max_keys = int(params.get("max_active_keys", 1))
    users = _iam(ev).get("users", [])
    bad = [
        u["id_hash"]
        for u in users
        if len([k for k in u.get("access_keys", []) if k.get("status") == "Active"]) > max_keys
    ]
    if not users:
        return {"status": "na", "reason": "no IAM users found"}
    if bad:
        return {"status": "fail", "reason": f"{len(bad)} user(s) exceed {max_keys} active access key(s)", "details": {"violations": bad}}
    return {"status": "pass", "reason": f"every user has at most {max_keys} active access key"}


@check("aws_iam.password_policy_strong")
def password_policy_strong(ev: dict, params: dict) -> dict:
    pp = _iam(ev).get("password_policy", {})
    if not pp.get("configured", False):
        return {"status": "fail", "reason": "no account password policy configured"}
    min_length = int(params.get("min_length", 14))
    reuse = int(params.get("reuse_prevention", 24))
    max_age = int(params.get("max_age_days", 90))
    checks = {
        "min_length": int(pp.get("min_length", 0)) >= min_length,
        "reuse_prevention": int(pp.get("reuse_prevention", 0)) >= reuse,
        "max_age_days": 0 < int(pp.get("max_age_days", 0)) <= max_age,
        "complexity": bool(pp.get("require_symbols")) and bool(pp.get("require_numbers")) and bool(pp.get("require_uppercase")) and bool(pp.get("require_lowercase")),
    }
    failed = [k for k, ok in checks.items() if not ok]
    details = {"policy": pp, "failed_conditions": failed}
    if not failed:
        return {"status": "pass", "reason": "password policy meets length, reuse, age and complexity requirements", "details": details}
    if len(failed) >= 2:
        return {"status": "fail", "reason": f"password policy missing {len(failed)} requirement(s): {', '.join(failed)}", "details": details}
    return {"status": "partial", "reason": f"password policy missing requirement: {failed[0]}", "details": details}


@check("aws_iam.least_privilege_admin")
def least_privilege_admin(ev: dict, params: dict) -> dict:
    users = _iam(ev).get("users", [])
    if not users:
        return {"status": "na", "reason": "no IAM users found"}
    admins = [u["id_hash"] for u in users if u.get("is_admin")]
    if admins:
        return {
            "status": "fail",
            "reason": f"{len(admins)} IAM user(s) hold AdministratorAccess directly; use roles/groups instead",
            "details": {"violations": admins, "checked": len(users)},
        }
    return {"status": "pass", "reason": "no IAM user holds AdministratorAccess directly", "details": {"checked": len(users)}}


@check("aws_iam.admin_users_mfa")
def admin_users_mfa(ev: dict, params: dict) -> dict:
    admins = [u for u in _iam(ev).get("users", []) if u.get("is_admin")]
    if not admins:
        return {"status": "na", "reason": "no IAM admin users found"}
    bad = [u["id_hash"] for u in admins if not u.get("mfa_enabled")]
    if bad:
        return {"status": "fail", "reason": f"{len(bad)} IAM admin user(s) without MFA", "details": {"violations": bad}}
    return {"status": "pass", "reason": f"all {len(admins)} IAM admin user(s) have MFA"}


@check("aws_iam.dormant_users_disabled")
def dormant_users_disabled(ev: dict, params: dict) -> dict:
    max_days = int(params.get("max_inactive_days", 90))
    users = _iam(ev).get("users", [])
    if not users:
        return {"status": "na", "reason": "no IAM users found"}
    dormant = [u["id_hash"] for u in users if int(u.get("last_activity_days", 0)) > max_days]
    if dormant:
        return {
            "status": "fail",
            "reason": f"{len(dormant)} IAM user(s) inactive for more than {max_days} days",
            "details": {"violations": dormant, "max_inactive_days": max_days},
        }
    return {"status": "pass", "reason": f"all IAM users active within {max_days} days"}


@check("aws_iam.role_trust_restricted")
def role_trust_restricted(ev: dict, params: dict) -> dict:
    roles = _iam(ev).get("roles", [])
    if not roles:
        return {"status": "na", "reason": "no IAM roles found"}
    bad = [r["id_hash"] for r in roles if r.get("has_wildcard_admin")]
    if bad:
        return {"status": "fail", "reason": f"{len(bad)} role(s) with wildcard/admin trust or name", "details": {"violations": bad}}
    return {"status": "pass", "reason": f"all {len(roles)} role(s) have restricted trust"}


@check("aws_iam.separate_duties")
def separate_duties(ev: dict, params: dict) -> dict:
    users = _iam(ev).get("users", [])
    if not users:
        return {"status": "na", "reason": "no IAM users found"}
    combined = [u["id_hash"] for u in users if u.get("is_admin") and u.get("access_keys")]
    if combined:
        return {"status": "fail", "reason": f"{len(combined)} user(s) combine admin rights and long-lived keys", "details": {"violations": combined}}
    return {"status": "pass", "reason": "no user combines direct admin rights with long-lived access keys"}
