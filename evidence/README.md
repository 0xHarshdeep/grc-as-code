# Evidence handling: retention and sanitisation

## What evidence is

Evidence is configuration metadata collected read-only from a source (AWS IAM,
S3, CloudTrail, GuardDuty, Config; GitHub org/repo; Google Workspace or
Microsoft 365). It is not object content, credentials, or personal data.

Each raw evidence file is a JSON envelope (`docs/evidence-schema.md`) with
provenance (`source`, `account_id`, `region`, `collected_at`, `api_version`,
`calls`) and a sanitised `data` block.

## Sanitisation (applied before write, in `connectors/base.py`)

- AWS access key ids (`AKIA…` / `ASIA…`) → `[REDACTED_AWS_KEY]`.
- Email addresses → `user:<sha256[:12]>` (stable pseudonym; not reversible).
- ARNs → `arn:redacted:<sha256[:12]>`.
- 40-character base64-ish strings (possible secret access keys) → `[REDACTED_LONG_SECRET]`.
- String leaves under secret-looking keys (`secret`, `password`, `token`,
  `private_key`, `session_key`, `access_key_id`, `credential`) → `[REDACTED]`.
  Boolean/count metadata such as `secret_scanning_enabled` or
  `open_secret_alerts` and structured config such as `password_policy` are
  preserved because checks need them and they are not secrets.

Identifiers such as usernames, bucket names, repo names, user ids and role ids
are hashed at collection time (`hash_id()` → 12 hex chars) so findings can be
correlated without publishing account names.

Policies are deliberately conservative: if a key or value looks secret, it is
redacted. Never store live credentials in evidence; never commit a `.env` file.

## Retention

| Data | Where | Retention |
|---|---|---|
| Live raw evidence (`evidence/raw/<date>/*.json`) | CI workflow artifact (not committed); optional private S3 bucket | 90 days (artifact default) |
| Fixture evidence (this repository, offline demo/clean runs) | `evidence/raw/<date>/*.json` tracked in git | Kept with the repo for reproducible demos; clearly labelled `is_fixture: true` |
| Full evaluated results (`results/<date>.json`) | Committed | Kept; small JSON (~112 controls) |
| Compact snapshots (`snapshots/<date>.json`) | Committed | Kept; < 100 KB/year at one snapshot per day |
| Rendered reports (`report/out/<date>/index.html`) | Generated locally / CI artifact | CI artifact 90 days; regenerable from results + snapshots |
| Policy mapping suggestions (`report/out/<date>/policy_mapping_suggestions.csv`) | Local / reviewer working copy | Reviewer decides; suggestions only, never evidence |
| Manual evidence uploads (`manual_evidence/`) | Not in this repo by default | Organisation policy; keep private and access-controlled |

Raw live evidence stays out of git by default because account metadata is
sensitive even after sanitisation. Only clearly labelled fixture evidence is
committed for offline reproduction.

## Handling rules

- Connectors are read-only; least-privilege policies are documented in
  `docs/threat-model.md`.
- Never commit `.env`, API keys, tokens, private keys or live evidence bundles.
- Never send real personal data from policies to a remote LLM; use
  `--provider ollama` locally or redact first.
- Report `is_fixture_run: true` content is sample data, not evidence of a real
  environment. Do not present fixture findings as a live audit result.
- Deleting evidence: remove the dated directory under `evidence/raw/<date>/`
  and the matching `results/<date>.json` + `snapshots/<date>.json` if a
  retraction is required; reports regenerate deterministically from those files.
