"""Microsoft 365 / Microsoft Graph read-only connector.

Live mode uses an app-registration bearer token with User.Read.All,
Directory.Read.All, UserAuthenticationMethod.Read.All,
RoleManagement.Read.Directory scopes. Offline mode reads a fixture JSON.
"""
from __future__ import annotations

import json
import urllib.parse
import urllib.request
from pathlib import Path

from .base import Connector, hash_id

CALLS = [
    "GET /users",
    "GET /reports/authenticationMethods/userRegistrationDetails",
    "GET /directoryRoles",
    "GET /roleManagement/directory/roleAssignments",
]


class M365Graph(Connector):
    name = "m365_graph"
    api_version = "msgraph-v1.0"

    def __init__(self, token: str | None = None, fixture_path: str | Path | None = None):
        super().__init__()
        self.token = token
        self.fixture_path = Path(fixture_path) if fixture_path else None

    def collect(self) -> dict:
        if self.fixture_path:
            raw = json.loads(self.fixture_path.read_text(encoding="utf-8"))
            for call in raw.get("calls", CALLS):
                self.record_call(call)
            doc = self.build_document(raw)
            doc["is_fixture"] = True
            doc["fixture_note"] = "Sample fixture data; not live Microsoft 365 evidence."
            return doc
        return self._collect_live()

    def _get(self, path: str) -> dict:
        url = f"https://graph.microsoft.com/v1.0{path}"
        self.record_call(url.split("?")[0].replace("https://graph.microsoft.com/v1.0", "GET "))
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {self.token}", "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _paged(self, path: str) -> list[dict]:
        items = []
        nxt = path
        while nxt:
            body = self._get(nxt)
            items.extend(body.get("value", []))
            nxt = body.get("@odata.nextLink", "")
            if nxt:
                parsed = urllib.parse.urlparse(nxt)
                nxt = parsed.path.replace("/v1.0", "") + ("?" + parsed.query if parsed.query else "")
        return items

    def _collect_live(self) -> dict:
        users_raw = self._paged("/users?$select=id,accountEnabled,userPrincipalName,displayName")
        reg = self._paged("/reports/authenticationMethods/userRegistrationDetails")
        reg_by_id = {r.get("id"): r for r in reg}
        users = []
        for u in users_raw:
            r = reg_by_id.get(u.get("id"), {})
            users.append(
                {
                    "id_hash": hash_id(u.get("id", "")),
                    "account_enabled": bool(u.get("accountEnabled")),
                    "mfa_registered": bool(r.get("isMfaRegistered")),
                    "methods": list(r.get("methodsRegistered") or []),
                }
            )
        roles_raw = self._paged("/directoryRoles")
        roles = []
        global_admin_count = 0
        for role in roles_raw:
            assignments = self._paged(f"/roleManagement/directory/roleAssignments?$filter=roleDefinitionId eq '{role.get('roleTemplateId')}'")
            if role.get("displayName") == "Global Administrator":
                global_admin_count = len(assignments)
            roles.append({"role": role.get("displayName", ""), "assignments_count": len(assignments)})
        return self.build_document(
            {
                "account_id": "",
                "region": "",
                "data": {"users": users, "roles": roles, "global_admin_count": global_admin_count},
            }
        )
