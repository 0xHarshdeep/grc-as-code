# Evidence schema

Every connector writes one sanitised JSON document per source per date:

```
evidence/raw/YYYY-MM-DD/<source>.json
```

`<source>` is one of: `aws_iam`, `aws_s3`, `aws_cloudtrail`, `aws_guardduty`,
`aws_config`, `github_org`, `github_repo`, `gws_admin`, `m365_graph`.

## Envelope

Common fields written by `connectors/base.py` (`Connector.build_document` /
`FixtureConnector.build_document`) and `scripts/demo_collect.py`:

| Field | Type | Required | Meaning |
|---|---|---|---|
| `source` | string | yes | Evidence source key; checks look up `ev[source]["data"]`. |
| `account_id` | string | yes | Account/org identifier from the source (may be a fixture placeholder). |
| `region` | string | yes | Home region the connector queried (default `ap-south-1`). |
| `collected_at` | string | yes | ISO-8601 timestamp with offset (`now_ist()`). Used for the 26 h freshness rule. |
| `api_version` | string | yes | Connector API identifier (`boto3`, `gh-api`, `google-admin-directory`, or `fixture`). |
| `calls` | array[string] | yes | Read-only API calls (or endpoints) used, for provenance. |
| `is_fixture` | boolean | no | `true` when the file came from `tests/fixtures/` or a fixture connector; never presented as live evidence. |
| `fixture_profile` | string | no | `demo` or `clean` for offline runs. |
| `fixture_file` | string | no | Path of the fixture that produced the data (offline runs only). |
| `fixture_note` | string | no | Human-readable disclaimer for fixture data. |
| `data` | object | yes | Source-specific, sanitised metadata consumed by checks. |

The evaluator (`engine/runner.py`) never mutates evidence; it reads
`evidence/raw/<date>/*.json`, records `evidence_hashes[source]` as
`sha256:<hex>` of the raw file bytes, and reports the timestamp from
`collected_at`.

## `data` shapes (as consumed by checks)

### `aws_iam`

```jsonc
{
  "root_mfa_enabled": true,
  "root_access_keys_present": false,
  "password_policy": {
    "configured": true, "min_length": 14, "max_age_days": 90,
    "reuse_prevention": 24, "require_uppercase": true,
    "require_lowercase": true, "require_numbers": true, "require_symbols": true
  },
  "users": [{
    "id_hash": "0123456789ab",          // sha256(original user id)[:12]
    "mfa_enabled": true,
    "console_access": true,
    "is_admin": false,                   // direct AdministratorAccess attachment
    "last_activity_days": 12,
    "access_keys": [{"age_days": 42, "status": "Active"}]
  }],
  "roles": [{
    "id_hash": "…", "has_wildcard_admin": false, "trust_principal_count": 1
  }]
}
```

Checks: `users_mfa_enabled`, `admin_users_mfa`, `root_mfa_enabled`,
`root_no_access_keys`, `access_key_rotation`, `single_access_key_per_user`,
`password_policy_strong`, `least_privilege_admin`, `dormant_users_disabled`,
`role_trust_restricted`, `separate_duties`.

### `aws_s3`

```jsonc
{
  "buckets": [{
    "name_hash": "…",
    "acl_public": false,
    "encryption": {"algorithm": "aws:kms", "kms_key": true},
    "policy_denies_insecure_transport": true,
    "public_access_block": {
      "block_public_acls": true, "block_public_policy": true,
      "ignore_public_acls": true, "restrict_public_buckets": true
    },
    "versioning": "Enabled"
  }]
}
```

Checks: `bucket_public_access_blocked`, `default_encryption`, `kms_encryption`,
`versioning_enabled`, `tls_only_policy`, `no_public_acl`,
`bucket_count_expected`.

### `aws_cloudtrail`

```jsonc
{
  "any_trail_logging": true,
  "trails": [{
    "name_hash": "…", "s3_bucket": "…", "s3_bucket_public": false,
    "home_region": "ap-south-1", "is_logging": true, "is_multi_region": true,
    "is_organization_trail": true, "log_file_validation": true,
    "cloudwatch_logs_arn_set": true, "selectors_include_read_events": true
  }]
}
```

Checks: `logging_active`, `multi_region_enabled`, `log_validation`,
`immutable_storage`, `organization_trail`, `management_events`.

### `aws_guardduty`

```jsonc
{"detectors": [{"id_hash": "…", "region": "ap-south-1", "status": "ENABLED",
  "finding_counts": {"high": 0, "medium": 1, "low": 2}}]}
```

Checks: `detector_enabled`, `no_open_high_findings`.

### `aws_config`

```jsonc
{"recorders": [{"name_hash": "…", "all_supported": true, "include_global_resources": true, "recording": true}],
 "rules": [{"name_hash": "…", "compliance_type": "COMPLIANT"}]}
```

Checks: `recorder_enabled`, `required_rules_compliant`.

### `github_org`

```jsonc
{
  "org": {"default_repo_permission": "read", "two_factor_required": true,
          "members_can_create_public_repos": false, "members_can_create_repositories": true,
          "plan_name": "free"},
  "member_count": 4,
  "outside_collaborators_count": 0,
  "actions_permissions": {"allowed_actions": "selected", "sha_pinning_required": true},
  "repos": [{"name_hash": "…", "visibility": "private", "archived": false,
             "fork": false, "default_branch": "main", "has_branch_protection": null}]
}
```

Checks: `org_mfa_required`, `no_public_repos_unexpected`,
`default_repo_permission_read`, `members_cannot_create_public_repos`,
`actions_permissions_restricted`, `outside_collaborators_limited` (and repo
checks fall back to `github_org.data.repos` when `github_repo` is absent).

### `github_repo`

```jsonc
{"repos": [{
  "name_hash": "…",
  "branch_protection": {"enabled": true, "required_reviews": 1, "dismiss_stale": true,
    "block_force_push": true, "enforce_admins": true, "require_status_checks": true,
    "require_signed_commits": true},
  "secret_scanning_enabled": true, "push_protection_enabled": true,
  "open_secret_alerts": 0, "dependabot_alerts_enabled": true,
  "open_dependabot_critical": 0, "signed_commits_required": true
}]}
```

Checks: `branch_protection_enabled`, `branch_reviews_required`,
`branch_force_push_blocked`, `branch_admin_enforced`,
`secret_scanning_enabled`, `push_protection_enabled`, `secret_alerts_no_open`,
`dependabot_enabled`, `dependabot_no_critical_open`,
`signed_commits_required`, `org_members_managed`.

### `gws_admin`

```jsonc
{
  "super_admin_count": 2,
  "recovery_options_set": true,
  "roles": [{"role_name": "Super Admin", "assignments_count": 2}],
  "users": [{"id_hash": "…", "is_2sv_enrolled": true, "is_admin": true,
             "last_login_days": 1, "suspended": false}]
}
```

Checks: `mfa_enrolled`, `admin_users_mfa`, `super_admin_minimized`,
`dormant_accounts_suspended`, `admin_roles_least_privilege`,
`recovery_options_set`, `users_inventoried`.

### `m365_graph`

```jsonc
{
  "global_admin_count": 2,
  "roles": [{"role": "Global Administrator", "assignments_count": 2}],
  "users": [{"id_hash": "…", "account_enabled": true,
             "methods": ["microsoftAuthenticator", "fido2"], "mfa_registered": true}]
}
```

Checks: `mfa_registered`, `global_admin_minimized`,
`admin_roles_least_privilege`, `users_inventoried`.

## Sanitisation invariants

`sanitize()` runs before any evidence is written (and again before report
rendering as defence in depth):

- `AKIA…`/`ASIA…` key ids, emails, ARNs and 40-char base64-ish strings are
  replaced with `[REDACTED_AWS_KEY]`, `user:<hash_id>`, `arn:redacted:<hash_id>`
  and `[REDACTED_LONG_SECRET]`.
- Secret-named string leaves become `[REDACTED]`; non-string counts/bools and
  config dicts (`secret_scanning_enabled`, `open_secret_alerts`,
  `password_policy`) survive because checks need them.
- Identifiers are pseudonymised with `hash_id()` (12 hex chars of SHA-256) at
  collection time.

See `evidence/README.md` for retention and `docs/threat-model.md` for the
trust boundaries and read-only guarantees.

## Evaluated results (`results/<date>.json`)

Top-level keys: `run_id`, `snapshot_date`, `evidence_hashes`,
`evidence_collected_at`, `is_fixture_run`, `summary`, `by_framework`,
`scorecards`, `gap_register`, `results`.

Each result row: `control_id`, `framework`, `ref`, `theme`, `title`, `intent`,
`status` (`pass|fail|partial|na|error`), `severity`, `owner`, `reason`,
`details`, `evidence_ref`, `evidence_sha256`, `evidence_collected_at`, `stale`,
`evidence_age_hours`, `remediation`, `checked_at`, `check_name`, `manual`,
`crosswalk`, `is_fixture`.
