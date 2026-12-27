"""Google Workspace Admin checks."""
from __future__ import annotations

from .registry import check


def _gws(ev: dict) -> dict:
    return ev.get("gws_admin", {}).get("data", {})


@check("gws.mfa_enrolled")
def mfa_enrolled(ev: dict, params: dict) -> dict:
    users = [u for u in _gws(ev).get("users", []) if not u.get("suspended")]
    if not users:
        return {"status": "na", "reason": "no active Workspace users found"}
    bad = [u["id_hash"] for u in users if not u.get("is_2sv_enrolled")]
    if bad:
        return {"status": "fail", "reason": f"{len(bad)} active user(s) not enrolled in 2-step verification", "details": {"violations": bad, "checked": len(users)}}
    return {"status": "pass", "reason": f"all {len(users)} active users enrolled in 2SV", "details": {"checked": len(users)}}


@check("gws.admin_users_mfa")
def admin_users_mfa(ev: dict, params: dict) -> dict:
    admins = [u for u in _gws(ev).get("users", []) if u.get("is_admin") and not u.get("suspended")]
    if not admins:
        return {"status": "na", "reason": "no active admin users found"}
    bad = [u["id_hash"] for u in admins if not u.get("is_2sv_enrolled")]
    if bad:
        return {"status": "fail", "reason": f"{len(bad)} admin user(s) without 2SV", "details": {"violations": bad}}
    return {"status": "pass", "reason": f"all {len(admins)} admin user(s) enrolled in 2SV"}


@check("gws.super_admin_minimized")
def super_admin_minimized(ev: dict, params: dict) -> dict:
    data = _gws(ev)
    if "super_admin_count" not in data:
        return {"status": "na", "reason": "no super admin data"}
    max_admins = int(params.get("max_super_admins", 2))
    count = int(data["super_admin_count"])
    if count == 0:
        return {"status": "fail", "reason": "no super admin assigned", "details": {"super_admin_count": 0}}
    if count > max_admins:
        return {"status": "fail", "reason": f"{count} super admin(s); max allowed is {max_admins}", "details": {"super_admin_count": count}}
    return {"status": "pass", "reason": f"{count} super admin(s) within limit of {max_admins}", "details": {"super_admin_count": count}}


@check("gws.dormant_accounts_suspended")
def dormant_accounts_suspended(ev: dict, params: dict) -> dict:
    max_days = int(params.get("max_inactive_days", 90))
    users = _gws(ev).get("users", [])
    if not users:
        return {"status": "na", "reason": "no Workspace users found"}
    active = [u for u in users if not u.get("suspended")]
    if not active:
        return {"status": "na", "reason": "no active Workspace users found"}
    known = [u for u in active if u.get("last_login_days") is not None]
    if not known:
        return {"status": "partial", "reason": "last-login evidence unavailable; dormant status unverified"}
    dormant = [u["id_hash"] for u in known if int(u["last_login_days"]) > max_days]
    if dormant:
        return {
            "status": "fail",
            "reason": f"{len(dormant)} active account(s) inactive for more than {max_days} days",
            "details": {"violations": dormant, "max_inactive_days": max_days},
        }
    return {"status": "pass", "reason": f"all active accounts logged in within {max_days} days"}


@check("gws.admin_roles_least_privilege")
def admin_roles_least_privilege(ev: dict, params: dict) -> dict:
    roles = _gws(ev).get("roles", [])
    if not roles:
        return {"status": "na", "reason": "no admin role data"}
    max_assignments = int(params.get("max_assignments_per_role", 5))
    over = [r["role_name"] for r in roles if int(r.get("assignments_count", 0)) > max_assignments]
    if over:
        return {"status": "fail", "reason": f"{len(over)} role(s) over-assigned", "details": {"violations": over}}
    return {"status": "pass", "reason": f"{len(roles)} admin role(s) within assignment limits"}


@check("gws.recovery_options_set")
def recovery_options_set(ev: dict, params: dict) -> dict:
    data = _gws(ev)
    if data.get("recovery_options_set"):
        return {"status": "pass", "reason": "admin account recovery options configured"}
    return {"status": "fail", "reason": "admin recovery options not configured"}


@check("gws.users_inventoried")
def users_inventoried(ev: dict, params: dict) -> dict:
    users = _gws(ev).get("users", [])
    if not users:
        return {"status": "na", "reason": "no Workspace users found"}
    max_users = int(params.get("max_users", 500))
    ids = [u.get("id_hash") for u in users]
    dupes = sorted({i for i in ids if i and ids.count(i) > 1})
    if len(users) > max_users:
        return {"status": "fail", "reason": f"{len(users)} users exceed inventory cap of {max_users}; review unapproved accounts", "details": {"count": len(users), "max_users": max_users}}
    if dupes:
        return {"status": "fail", "reason": "duplicate identity records in directory evidence", "details": {"violations": dupes}}
    return {"status": "pass", "reason": f"{len(users)} Workspace user(s) inventoried cleanly", "details": {"count": len(users)}}
