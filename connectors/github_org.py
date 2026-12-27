"""GitHub organisation read-only connector using the `gh api` CLI.

Live mode shells out to `gh api` so the exact REST endpoint is visible in the
code and no token wrapper is needed. Offline mode reads a fixture JSON file.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from .base import Connector, hash_id

CALLS = [
    "GET /orgs/{org}",
    "GET /orgs/{org}/repos",
    "GET /orgs/{org}/members",
    "GET /orgs/{org}/outside_collaborators",
    "GET /orgs/{org}/actions/permissions",
]


class GitHubOrg(Connector):
    name = "github_org"
    api_version = "gh-api"

    def __init__(self, org: str | None = None, fixture_path: str | Path | None = None):
        super().__init__()
        self.org = org
        self.fixture_path = Path(fixture_path) if fixture_path else None

    def _gh(self, endpoint: str):
        self.record_call(endpoint)
        out = subprocess.run(
            ["gh", "api", endpoint, "--paginate"], capture_output=True, text=True, check=True
        )
        # --paginate concatenates JSON arrays/lines; handle common shapes.
        text = out.stdout.strip()
        if not text:
            return []
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            # Multiple JSON documents in sequence; take the first page's array.
            first = []
            decoder = json.JSONDecoder()
            idx = 0
            while idx < len(text):
                obj, end = decoder.raw_decode(text[idx:])
                first.extend(obj if isinstance(obj, list) else [obj])
                idx += end
                while idx < len(text) and text[idx].isspace():
                    idx += 1
            return first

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

    def _collect_live(self) -> dict:
        org = self.org
        if not org:
            raise RuntimeError("GitHubOrg requires org name or fixture_path")
        meta = self._gh(f"/orgs/{org}")
        repos_raw = self._gh(f"/orgs/{org}/repos")
        members = self._gh(f"/orgs/{org}/members")
        outside = self._gh(f"/orgs/{org}/outside_collaborators")
        actions = self._gh(f"/orgs/{org}/actions/permissions")
        repos = []
        for r in repos_raw:
            repos.append(
                {
                    "name_hash": hash_id(r.get("full_name", r.get("name", ""))),
                    "visibility": r.get("visibility", "private"),
                    "archived": bool(r.get("archived")),
                    "default_branch": r.get("default_branch", "main"),
                    "has_branch_protection": None,
                    "fork": bool(r.get("fork")),
                }
            )
        return self.build_document(
            {
                "account_id": org,
                "region": "",
                "data": {
                    "org": {
                        "two_factor_required": bool(meta.get("two_factor_requirement_enabled")),
                        "default_repo_permission": meta.get("default_repository_permission", "read"),
                        "members_can_create_public_repos": bool(
                            meta.get("members_can_create_public_repositories")
                        ),
                        "members_can_create_repositories": bool(meta.get("members_can_create_repositories", True)),
                        "plan_name": (meta.get("plan") or {}).get("name", "free"),
                    },
                    "repos": repos,
                    "member_count": len(members) if isinstance(members, list) else 0,
                    "outside_collaborators_count": len(outside) if isinstance(outside, list) else 0,
                    "actions_permissions": {
                        "allowed_actions": actions.get("allowed_actions", "all"),
                        "sha_pinning_required": bool(actions.get("sha_pinning_required")),
                    },
                },
            },
            org,
            "",
        )
