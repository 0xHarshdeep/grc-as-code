"""Microsoft 365 / Graph checks (mirror of the GWS checks)."""
from __future__ import annotations

from .registry import check


def _m365(ev: dict) -> dict:
    return ev.get("m365_graph", {}).get("data", {})


@check("m365.mfa_registered")
def mfa_registered(ev: dict, params: dict) -> dict:
    users = [u for u in _m365(ev).get("users", []) if u.get("account_enabled")]
    if not users:
        return {"status": "na", "reason": "no active Entra users found"}
    bad = [u["id_hash"] for u in users if not u.get("mfa_registered")]
    if bad:
        return {"status": "fail", "reason": f"{len(bad)} active user(s) not registered for MFA", "details": {"violations": bad, "checked": len(users)}}
    return {"status": "pass", "reason": f"all {len(users)} active users registered for MFA", "details": {"checked": len(users)}}


@check("m365.global_admin_minimized")
def global_admin_minimized(ev: dict, params: dict) -> dict:
    data = _m365(ev)
    if "global_admin_count" not in data:
        return {"status": "na", "reason": "no global admin data"}
    max_admins = int(params.get("max_global_admins", 2))
    count = int(data["global_admin_count"])
    if count == 0:
        return {"status": "fail", "reason": "no global admin assigned"}
    if count > max_admins:
        return {"status": "fail", "reason": f"{count} global admin(s); max allowed is {max_admins}", "details": {"global_admin_count": count}}
    return {"status": "pass", "reason": f"{count} global admin(s) within limit of {max_admins}"}


@check("m365.admin_roles_least_privilege")
def admin_roles_least_privilege(ev: dict, params: dict) -> dict:
    roles = _m365(ev).get("roles", [])
    if not roles:
        return {"status": "na", "reason": "no directory role data"}
    max_assignments = int(params.get("max_assignments_per_role", 5))
    over = [r["role"] for r in roles if int(r.get("assignments_count", 0)) > max_assignments]
    if over:
        return {"status": "fail", "reason": f"{len(over)} role(s) over-assigned", "details": {"violations": over}}
    return {"status": "pass", "reason": f"{len(roles)} directory role(s) within assignment limits"}


@check("m365.users_inventoried")
def users_inventoried(ev: dict, params: dict) -> dict:
    users = _m365(ev).get("users", [])
    if not users:
        return {"status": "na", "reason": "no Entra users found"}
    max_users = int(params.get("max_users", 500))
    ids = [u.get("id_hash") for u in users]
    dupes = sorted({i for i in ids if i and ids.count(i) > 1})
    if len(users) > max_users:
        return {"status": "fail", "reason": f"{len(users)} users exceed inventory cap of {max_users}; review unapproved accounts", "details": {"count": len(users), "max_users": max_users}}
    if dupes:
        return {"status": "fail", "reason": "duplicate identity records in Entra evidence", "details": {"violations": dupes}}
    return {"status": "pass", "reason": f"{len(users)} Entra user(s) inventoried cleanly", "details": {"count": len(users)}}
