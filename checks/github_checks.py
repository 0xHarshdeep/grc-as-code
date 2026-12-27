"""GitHub org and repository checks."""
from __future__ import annotations

from .registry import check


def _org(ev: dict) -> dict:
    return ev.get("github_org", {}).get("data", {})


def _repos(ev: dict) -> list[dict]:
    data = ev.get("github_repo", {}).get("data", {})
    if data.get("repos"):
        return data["repos"]
    return ev.get("github_org", {}).get("data", {}).get("repos", [])


@check("github.org_mfa_required")
def org_mfa_required(ev: dict, params: dict) -> dict:
    data = _org(ev)
    org = data.get("org")
    if not org:
        return {"status": "na", "reason": "no GitHub org data found"}
    if org.get("two_factor_required"):
        return {"status": "pass", "reason": "organisation requires two-factor authentication"}
    return {"status": "fail", "reason": "organisation does not require two-factor authentication"}


@check("github.no_public_repos_unexpected")
def no_public_repos_unexpected(ev: dict, params: dict) -> dict:
    repos = _repos(ev)
    if not repos:
        return {"status": "na", "reason": "no repositories found"}
    public = [r["name_hash"] for r in repos if r.get("visibility") == "public"]
    if public:
        return {"status": "fail", "reason": f"{len(public)} public repositor(ies) present", "details": {"violations": public}}
    return {"status": "pass", "reason": "no public repositories present"}


@check("github.default_repo_permission_read")
def default_repo_permission_read(ev: dict, params: dict) -> dict:
    org = _org(ev).get("org")
    if not org:
        return {"status": "na", "reason": "no GitHub org data found"}
    perm = org.get("default_repo_permission", "write")
    if perm == "read":
        return {"status": "pass", "reason": "default repository permission is read"}
    return {"status": "fail", "reason": f"default repository permission is {perm}", "details": {"default_repo_permission": perm}}


@check("github.members_cannot_create_public_repos")
def members_cannot_create_public_repos(ev: dict, params: dict) -> dict:
    org = _org(ev).get("org")
    if not org:
        return {"status": "na", "reason": "no GitHub org data found"}
    if not org.get("members_can_create_public_repos", False):
        return {"status": "pass", "reason": "members cannot create public repositories"}
    return {"status": "fail", "reason": "members can create public repositories"}


@check("github.actions_permissions_restricted")
def actions_permissions_restricted(ev: dict, params: dict) -> dict:
    perms = _org(ev).get("actions_permissions") or {}
    if not perms:
        return {"status": "na", "reason": "no GitHub Actions permission data"}
    allowed = perms.get("allowed_actions", "all")
    if allowed in ("selected", "local_only"):
        return {"status": "pass", "reason": f"GitHub Actions restricted to {allowed}"}
    return {"status": "fail", "reason": f"GitHub Actions allow {allowed} actions", "details": {"allowed_actions": allowed}}


@check("github.outside_collaborators_limited")
def outside_collaborators_limited(ev: dict, params: dict) -> dict:
    data = _org(ev)
    if "outside_collaborators_count" not in data:
        return {"status": "na", "reason": "no outside collaborator data"}
    count = int(data["outside_collaborators_count"])
    max_allowed = int(params.get("max_outside_collaborators", 0))
    if count > max_allowed:
        return {"status": "fail", "reason": f"{count} outside collaborator(s); max allowed is {max_allowed}", "details": {"count": count}}
    return {"status": "pass", "reason": f"{count} outside collaborator(s) within limit"}


@check("github.branch_protection_enabled")
def branch_protection_enabled(ev: dict, params: dict) -> dict:
    repos = [r for r in _repos(ev) if r.get("branch_protection") is not None]
    if not repos:
        return {"status": "na", "reason": "no branch protection evidence found"}
    active = [r for r in repos if not r.get("archived")]
    if not active:
        return {"status": "na", "reason": "no active repositories"}
    bad = [r["name_hash"] for r in active if not r.get("branch_protection", {}).get("enabled")]
    if bad:
        return {"status": "fail", "reason": f"{len(bad)} active repositor(ies) lack branch protection", "details": {"violations": bad, "checked": len(active)}}
    return {"status": "pass", "reason": f"all {len(active)} active repositor(ies) protect default branch", "details": {"checked": len(active)}}


@check("github.branch_reviews_required")
def branch_reviews_required(ev: dict, params: dict) -> dict:
    min_reviews = int(params.get("min_reviews", 1))
    repos = [r for r in _repos(ev) if not r.get("archived") and r.get("branch_protection") is not None]
    if not repos:
        return {"status": "na", "reason": "no branch protection evidence found"}
    bad = [
        r["name_hash"]
        for r in repos
        if not r.get("branch_protection", {}).get("enabled")
        or int(r.get("branch_protection", {}).get("required_reviews", 0)) < min_reviews
        or not r.get("branch_protection", {}).get("dismiss_stale")
    ]
    if bad:
        return {"status": "fail", "reason": f"{len(bad)} repositor(ies) do not require review with stale dismissal", "details": {"violations": bad}}
    return {"status": "pass", "reason": f"reviews required on all {len(repos)} active repositor(ies)"}


@check("github.branch_force_push_blocked")
def branch_force_push_blocked(ev: dict, params: dict) -> dict:
    repos = [r for r in _repos(ev) if not r.get("archived") and r.get("branch_protection") is not None]
    if not repos:
        return {"status": "na", "reason": "no branch protection evidence found"}
    bad = [
        r["name_hash"]
        for r in repos
        if not r.get("branch_protection", {}).get("enabled")
        or not r.get("branch_protection", {}).get("block_force_push")
    ]
    if bad:
        return {"status": "fail", "reason": f"{len(bad)} repositor(ies) allow force pushes", "details": {"violations": bad}}
    return {"status": "pass", "reason": "force pushes blocked on all protected repositories"}


@check("github.branch_admin_enforced")
def branch_admin_enforced(ev: dict, params: dict) -> dict:
    repos = [r for r in _repos(ev) if not r.get("archived") and r.get("branch_protection") is not None]
    if not repos:
        return {"status": "na", "reason": "no branch protection evidence found"}
    bad = [
        r["name_hash"]
        for r in repos
        if not r.get("branch_protection", {}).get("enabled")
        or not r.get("branch_protection", {}).get("enforce_admins")
    ]
    if bad:
        return {"status": "fail", "reason": f"{len(bad)} repositor(ies) do not enforce protection for admins", "details": {"violations": bad}}
    return {"status": "pass", "reason": "branch protection enforced for administrators"}


@check("github.secret_scanning_enabled")
def secret_scanning_enabled(ev: dict, params: dict) -> dict:
    repos = [r for r in _repos(ev) if not r.get("archived")]
    if not repos:
        return {"status": "na", "reason": "no active repositories"}
    bad = [r["name_hash"] for r in repos if not r.get("secret_scanning_enabled")]
    if bad:
        return {"status": "fail", "reason": f"{len(bad)} repositor(ies) lack secret scanning", "details": {"violations": bad}}
    return {"status": "pass", "reason": "secret scanning enabled on all active repositories"}


@check("github.push_protection_enabled")
def push_protection_enabled(ev: dict, params: dict) -> dict:
    repos = [r for r in _repos(ev) if not r.get("archived")]
    if not repos:
        return {"status": "na", "reason": "no active repositories"}
    bad = [r["name_hash"] for r in repos if not r.get("push_protection_enabled")]
    if bad:
        return {"status": "fail", "reason": f"{len(bad)} repositor(ies) lack push protection", "details": {"violations": bad}}
    return {"status": "pass", "reason": "secret scanning push protection enabled on all repositories"}


@check("github.secret_alerts_no_open")
def secret_alerts_no_open(ev: dict, params: dict) -> dict:
    repos = [r for r in _repos(ev) if not r.get("archived")]
    if not repos:
        return {"status": "na", "reason": "no active repositories"}
    open_total = sum(int(r.get("open_secret_alerts", 0)) for r in repos)
    if open_total > 0:
        bad = [r["name_hash"] for r in repos if int(r.get("open_secret_alerts", 0)) > 0]
        return {"status": "fail", "reason": f"{open_total} open secret scanning alert(s)", "details": {"violations": bad, "open_alerts": open_total}}
    return {"status": "pass", "reason": "no open secret scanning alerts"}


@check("github.dependabot_enabled")
def dependabot_enabled(ev: dict, params: dict) -> dict:
    repos = [r for r in _repos(ev) if not r.get("archived")]
    if not repos:
        return {"status": "na", "reason": "no active repositories"}
    bad = [r["name_hash"] for r in repos if not r.get("dependabot_alerts_enabled")]
    if bad:
        return {"status": "fail", "reason": f"{len(bad)} repositor(ies) lack Dependabot alerts", "details": {"violations": bad}}
    return {"status": "pass", "reason": "Dependabot alerts enabled on all active repositories"}


@check("github.dependabot_no_critical_open")
def dependabot_no_critical_open(ev: dict, params: dict) -> dict:
    repos = [r for r in _repos(ev) if not r.get("archived")]
    if not repos:
        return {"status": "na", "reason": "no active repositories"}
    total = sum(int(r.get("open_dependabot_critical", 0)) for r in repos)
    if total > 0:
        bad = [r["name_hash"] for r in repos if int(r.get("open_dependabot_critical", 0)) > 0]
        return {"status": "fail", "reason": f"{total} open critical Dependabot alert(s)", "details": {"violations": bad, "open_critical": total}}
    return {"status": "pass", "reason": "no open critical Dependabot alerts"}


@check("github.signed_commits_required")
def signed_commits_required(ev: dict, params: dict) -> dict:
    repos = [r for r in _repos(ev) if not r.get("archived") and r.get("branch_protection") is not None]
    if not repos:
        return {"status": "na", "reason": "no branch protection evidence found"}
    bad = [r["name_hash"] for r in repos if not r.get("signed_commits_required")]
    if bad:
        return {"status": "fail", "reason": f"{len(bad)} repositor(ies) do not require signed commits", "details": {"violations": bad}}
    return {"status": "pass", "reason": "signed commits required on all protected repositories"}


@check("github.org_members_managed")
def org_members_managed(ev: dict, params: dict) -> dict:
    data = _org(ev)
    if "member_count" not in data:
        return {"status": "na", "reason": "no org member data"}
    if int(data["member_count"]) == 0:
        return {"status": "na", "reason": "no org members found"}
    max_members = int(params.get("max_members", 100))
    if int(data["member_count"]) > max_members:
        return {"status": "fail", "reason": f"{data['member_count']} org members exceed approved cap of {max_members}", "details": {"member_count": data["member_count"]}}
    return {"status": "pass", "reason": f"{data['member_count']} org member(s) inventoried", "details": {"member_count": data["member_count"]}}
