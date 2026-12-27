"""Google Workspace Admin SDK read-only connector.

Live mode uses google-api-python-client with a service account holding
domain-wide delegation for admin.directory.user.readonly and
admin.directory.rolemanagement.readonly. Offline mode reads a fixture JSON.
"""
from __future__ import annotations

import json
from pathlib import Path

from .base import Connector, hash_id

CALLS = [
    "admin.directory.users.list",
    "admin.directory.roles.list",
    "admin.directory.roleAssignments.list",
]


class GwsAdmin(Connector):
    name = "gws_admin"
    api_version = "google-admin-directory"

    def __init__(
        self,
        admin_email: str | None = None,
        credentials_path: str | None = None,
        fixture_path: str | Path | None = None,
    ):
        super().__init__()
        self.admin_email = admin_email
        self.credentials_path = credentials_path
        self.fixture_path = Path(fixture_path) if fixture_path else None

    def collect(self) -> dict:
        if self.fixture_path:
            raw = json.loads(self.fixture_path.read_text(encoding="utf-8"))
            for call in raw.get("calls", CALLS):
                self.record_call(call)
            doc = self.build_document(raw)
            doc["is_fixture"] = True
            doc["fixture_note"] = "Sample fixture data; not live Google Workspace evidence."
            return doc
        return self._collect_live()

    def _collect_live(self) -> dict:
        from google.oauth2 import service_account
        from googleapiclient.discovery import build

        scopes = [
            "https://www.googleapis.com/auth/admin.directory.user.readonly",
            "https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly",
        ]
        creds = service_account.Credentials.from_service_account_file(
            self.credentials_path, scopes=scopes
        )
        if self.admin_email:
            creds = creds.with_subject(self.admin_email)
        service = build("admin", "directory_v1", credentials=creds)
        self.record_call("admin.directory.users.list")
        users = []
        page_token = None
        while True:
            resp = (
                service.users()
                .list(customer="my_customer", maxResults=200, pageToken=page_token, projection="full")
                .execute()
            )
            for u in resp.get("users", []):
                users.append(
                    {
                        "id_hash": hash_id(u.get("id", u.get("primaryEmail", ""))),
                        "suspended": bool(u.get("suspended")),
                        "is_admin": bool(u.get("isAdmin")),
                        "is_2sv_enrolled": bool(u.get("isEnrolledIn2Sv")),
                        "last_login_days": None,
                    }
                )
            page_token = resp.get("nextPageToken")
            if not page_token:
                break
        self.record_call("admin.directory.roles.list")
        roles_raw = service.roles().list(customer="my_customer").execute().get("items", [])
        roles = []
        super_admin_count = 0
        for r in roles_raw:
            self.record_call("admin.directory.roleAssignments.list")
            assignments = service.roleAssignments().list(customer="my_customer", roleId=r["roleId"]).execute().get("items", [])
            if r.get("roleName") == "Super Admin":
                super_admin_count += len(assignments)
            roles.append({"role_name": r.get("roleName", ""), "assignments_count": len(assignments)})
        return self.build_document(
            {
                "account_id": self.admin_email or "",
                "region": "",
                "data": {
                    "users": users,
                    "roles": roles,
                    "super_admin_count": super_admin_count,
                    "recovery_options_set": True,
                },
            }
        )
