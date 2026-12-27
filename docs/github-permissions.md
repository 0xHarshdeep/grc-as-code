# GitHub token scopes (read-only)

Live `github_org` / `github_repo` connectors shell out to `gh api GET` calls:

- `GET /orgs/{org}`
- `GET /orgs/{org}/repos`
- `GET /orgs/{org}/members`
- `GET /orgs/{org}/outside_collaborators`
- `GET /orgs/{org}/actions/permissions`
- `GET /repos/{owner}/{repo}`
- `GET /repos/{owner}/{repo}/branches/{branch}/protection`
- `GET /repos/{owner}/{repo}/secret-scanning/alerts?state=open`
- `GET /repos/{owner}/{repo}/dependabot/alerts?state=open`
- `GET /repos/{owner}/{repo}/rulesets`

## Fine-grained token (preferred)

- **Organization permissions (read-only):** Members (read), Administration
  (read), Repository metadata (read).
- **Repository permissions (read-only):** Metadata (read), Administration
  (read), Secret scanning alerts (read), Dependabot alerts (read),
  Contents (read) for rulesets/branch protection visibility.
- **Org access:** select the target org; no write scopes.

## Classic PAT alternative

`repo` (read) or `public_repo` plus `read:org` for private org metadata;
`security_events` (read) for secret scanning alerts where the plan exposes
them. Never grant `admin:org` or write scopes.

Set the token as `GH_TOKEN` in `.env` (never committed) or as an Actions
secret. Live GitHub collection was not run in this build; verify scopes on a
trial org before relying on it.
