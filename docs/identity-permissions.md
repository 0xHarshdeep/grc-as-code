# Identity provider permissions (read-only)

## Google Workspace (`gws_admin`)

The live connector uses a service account with domain-wide delegation to
call the Admin SDK Directory API read-only scopes:

- `https://www.googleapis.com/auth/admin.directory.user.readonly`
- `https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly`

Configuration: set `GOOGLE_APPLICATION_CREDENTIALS` to the service-account
JSON file and `GWS_ADMIN_EMAIL` to a super-admin account that the service
account impersonates. Restrict the service account to these two scopes only in
the Admin Console (Security → API controls → Domain-wide delegation).

Data read: user list with 2SV enrollment, admin role assignments, super-admin
count, last-login age, suspended flag, recovery options. Identifiers are
hashed before write; emails are never stored.

## Microsoft 365 (`m365_graph`)

The live connector calls Microsoft Graph read-only endpoints:

- `GET /users`
- `GET /reports/authenticationMethods/userRegistrationDetails`
- `GET /directoryRoles`
- `GET /roleManagement/directory/roleAssignments`

Grant an app registration application permission `User.Read.All`,
`AuditLog.Read.All`, `Directory.Read.All` (all read-only, admin consent
required) and supply a token via `M365_GRAPH_TOKEN` or client credentials.
No write or send scopes.

Neither GWS nor M365 live mode was exercised in this build (no tenant was
connected); verify the scopes on a trial tenant before relying on live data.
