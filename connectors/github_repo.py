"""GitHub repository protection and security-feature connector (read-only)."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from .base import Connector, hash_id

CALLS = [
    "GET /repos/{owner}/{repo}",
    "GET /repos/{owner}/{repo}/branches/{branch}/protection",
    "GET /repos/{owner}/{repo}/secret-scanning/alerts?state=open",
    "GET /repos/{owner}/{repo}/dependabot/alerts?state=open",
    "GET /repos/{owner}/{repo}/rulesets",
]


class GitHubRepo(Connector):
    name = "github_repo"
    api_version = "gh-api"

    def __init__(
        self,
        org: str | None = None,
        repos: list[str] | None = None,
        fixture_path: str | Path | None = None,
    ):
        super().__init__()
        self.org = org
        self.repos = repos or []
        self.fixture_path = Path(fixture_path) if fixture_path else None

    def collect(self) -> dict:
        if self.fixture_path:
            raw = json.loads(self.fixture_path.read_text(encoding="utf-8"))
            for call in raw.get("calls", CALLS):
                self.record_call(call)
            doc = self.build_document(raw)
            doc["is_fixture"] = True
            doc["fixture_note"] = "Sample fixture data; not live GitHub evidence."
            return doc
        return self._collect_live()

    def _gh(self, endpoint: str, allow_404: bool = False):
        self.record_call(endpoint.split("?")[0])
        proc = subprocess.run(["gh", "api", endpoint], capture_output=True, text=True)
        if proc.returncode != 0:
            if allow_404 and ("404" in proc.stderr or "Not Found" in proc.stderr):
                return None
            raise RuntimeError(f"gh api {endpoint} failed: {proc.stderr.strip()}")
        text = proc.stdout.strip()
        return json.loads(text) if text else None

    def _collect_live(self) -> dict:
        out_repos = []
        for full in self.repos:
            meta = self._gh(f"/repos/{full}", allow_404=True) or {}
            default_branch = meta.get("default_branch", "main")
            prot = self._gh(f"/repos/{full}/branches/{default_branch}/protection", allow_404=True)
            sec = meta.get("security_and_analysis", {}) or {}
            secret_alerts = self._gh(f"/repos/{full}/secret-scanning/alerts?state=open", allow_404=True) or []
            dep_alerts = self._gh(f"/repos/{full}/dependabot/alerts?state=open", allow_404=True) or []
            critical_dep = sum(1 for a in dep_alerts if (a.get("security_advisory") or {}).get("severity") == "critical")
            branch_protection = {"enabled": prot is not None}
            if prot:
                reviews = prot.get("required_pull_request_reviews") or {}
                branch_protection.update(
                    {
                        "required_reviews": reviews.get("required_approving_review_count", 0),
                        "dismiss_stale": bool(reviews.get("dismiss_stale_reviews")),
                        "block_force_push": not bool((prot.get("allow_force_pushes") or {}).get("enabled", False)),
                        "require_status_checks": bool(prot.get("required_status_checks")),
                        "enforce_admins": bool((prot.get("enforce_admins") or {}).get("enabled")),
                        "require_signed_commits": bool(
                            (prot.get("required_signatures") or {}).get("enabled")
                        ),
                    }
                )
            out_repos.append(
                {
                    "name_hash": hash_id(full),
                    "branch_protection": branch_protection,
                    "secret_scanning_enabled": (sec.get("secret_scanning") or {}).get("status") == "enabled",
                    "push_protection_enabled": (sec.get("secret_scanning_push_protection") or {}).get("status")
                    == "enabled",
                    "dependabot_alerts_enabled": True if dep_alerts else bool(meta.get("dependabot_alerts_enabled", True)),
                    "open_dependabot_critical": critical_dep,
                    "open_secret_alerts": len(secret_alerts) if isinstance(secret_alerts, list) else 0,
                    "signed_commits_required": branch_protection.get("require_signed_commits", False),
                }
            )
        return self.build_document({"account_id": self.org or "", "region": "", "data": {"repos": out_repos}})
