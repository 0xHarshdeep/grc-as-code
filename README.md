# GRC-as-Code

Compliance-as-code for ISO/IEC 27001:2022, SOC 2, India DPDP Act 2023 and NIST CSF 2.0.
YAML controls → read-only evidence connectors → deterministic pass/fail → dated HTML gap report → daily diff in GitHub Actions.

> Readiness and gap assessment only. Not an audit, certification, or legal advice.

## Results

Measured on 2026-12-27 on **offline, clearly labelled fixture evidence** (`tests/fixtures/{clean,demo}/`).
No live AWS, GitHub, Google Workspace or Microsoft 365 account was connected for these numbers.
Numbers below come from `python scripts/metrics.py --markdown` and `scripts/build_all.sh`; no figures are illustrative.

<!-- metrics:start -->
| Metric | Value |
|---|---|
| Controls in catalogue | `112` (ISO `55` · SOC 2 `25` · DPDP `15` · CSF `17`) |
| Automated / manual-evidence | `56` / `56` |
| Check functions implemented | `57` (`32` referenced by the catalogue; others available for extension) |
| Cross-framework mappings | `36` across 4 frameworks (`controls/crosswalk/crosswalk.yaml`, rendered in [docs/crosswalk.md](docs/crosswalk.md)) |
| Tests | `111` passed (`pytest tests/ -q`) |
| Demo profile (deliberately misconfigured fixture) | `36%` weighted (`weighted 59/165`) — `21` pass · `4` partial · `31` fail · `56` na · `0` error; `5` critical / `26` high gaps |
| Clean profile (all automated checks pass) | `100%` weighted (`weighted 161/161`) — `55` pass · `0` partial · `0` fail · `57` na · `0` error; `0` critical / `0` high gaps |
| Policy mapper dry-run (sample policy) | `9` chunks, `980` estimated chunk tokens, `~588` estimated prompt tokens/chunk; no network call, no API key |
<!-- metrics:end -->

Per-framework breakdown from the demo profile (`results/2026-12-27.json`):

| Framework | pass | partial | fail | na | error | weighted score |
|---|---:|---:|---:|---:|---:|---:|
| ISO/IEC 27001:2022 | 13 | 1 | 15 | 26 | 0 | 42% |
| SOC 2 TSC | 4 | 2 | 7 | 12 | 0 | 29% |
| India DPDP Act 2023 | 1 | 0 | 3 | 11 | 0 | 25% |
| NIST CSF 2.0 | 3 | 1 | 6 | 7 | 0 | 30% |
| **Total** | **21** | **4** | **31** | **56** | **0** | **36%** |

> **Evidence is offline fixture data.** `scripts/demo_collect.py` copies sample fixtures into
> `evidence/raw/2026-12-27/` with `is_fixture: true`, `fixture_profile` and a `fixture_note`; the report
> shows a fixture-data banner (`report/out/2026-12-27/index.html`). The `clean` profile has one IAM
> fixture user with `is_admin` set to `false` so that every automated check passes; the `demo` profile
> keeps deliberately misconfigured resources for the “party trick” (high/critical gaps).

Rendered report (self-contained, monotonic HTML; no screenshots committed — open locally):
`report/out/2026-12-27/index.html` · diff: `report/out/2026-12-27/diff.json`.

## Findings worth reading (top 3 from the demo fixture run)

1. **MFA is missing on one console user** — 1 IAM console user has no MFA device; the same finding
   drives critical failures in `ISO-A.5.17` (Authentication information), `SOC2-CC6.1` (Logical
   access) , `DPDP-05` (reasonable security safeguards) and `CSF-PR.AA-03` (authentication). Owner:
   Cloud Platform. Status: **Open**.

2. **The demo S3 bucket has no default encryption** — 1 bucket has neither S3-managed nor KMS
   encryption at rest; it also lacks a TLS-only bucket policy and public access blocks. Drives
   critical `ISO-A.8.24` and high `CSF-PR.DS-01`, `DPDP-06`, `ISO-A.5.14`, `SOC2-CC6.7`,
   `CSF-PR.DS-02`. Owner: Cloud Platform. Status: **Open**.

3. **One IAM user holds `AdministratorAccess` directly and one repo lacks protection** — direct
   admin on an IAM user is a high least-privilege gap (`SOC2-CC6.3`, `CSF-PR.AA-01`,
   `ISO-A.5.18`); a demo GitHub repo has open secret-scanning and critical Dependabot alerts,
   no branch protection and no signed commits (`ISO-A.8.12`, `ISO-A.8.8`, `CSF-ID.RA-01`,
   `CSF-PR.PS-01`, `SOC2-CC8.1`). Owners: Cloud Platform / AppSec. Status: **Open**.

Evidence links and full remediation text are in the gap register of
`report/out/2026-12-27/index.html` and in `results/2026-12-27.json`.

## Quickstart

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # only needed for live connectors; names only

# Offline reproducible pipeline on clearly labelled fixture data:
make demo              # scripts/build_all.sh --date 2026-12-27 --profile demo
make clean             # same pipeline with the all-pass clean fixture
make test              # pytest tests/ -q
make validate          # catalogue + crosswalk validation
make metrics           # measured numbers from latest results

# Individual steps:
make collect PROFILE=demo DATE=2026-12-27
make evaluate DATE=2026-12-27
make snapshot DATE=2026-12-27
make report DATE=2026-12-27
make diff DATE=2026-12-27

# Optional policy mapper (offline dry-run; no API key, no network):
python -m policy_mapper.map_policy policy_mapper/samples/sample_privacy_policy.md \
  --provider ollama --dry-run
```

`make demo` runs six steps: validate → `scripts/demo_collect.py` → `engine.runner` → snapshot →
`report/build_report.py` → `report/diff_report.py` and prints
`done: report/out/<date>/index.html, results/<date>.json, snapshots/<date>.json`.
Docker-free, DB-free.

For a live fork: set `AWS_ROLE_ARN` (OIDC preferred), `GRC_GH_TOKEN` (or `GH_TOKEN`),
`GOOGLE_APPLICATION_CREDENTIALS` + `GWS_ADMIN_EMAIL` (or `M365_GRAPH_TOKEN`) as Actions secrets; the
daily workflow outline runs at `30 21 * * *` (02:30 IST). Note that **live mode is implemented but was
not exercised against real accounts in this build**.

## Architecture

```
controls/**/*.yaml ──► engine/catalogue.py (schema + semantics)
       │                       │
       │                 engine/runner.py ◄── evidence/raw/<date>/*.json ◄── connectors/* (read-only, sanitised)
       │                       │
       │                 engine/scoring.py ──► results/<date>.json
       │                       │
       │                 engine/snapshot.py ──► snapshots/<date>.json ──► engine/diff.py
       │                       │
       └──────────────► report/build_report.py + report/templates/*.html ──► report/out/<date>/index.html
                               │
                       report/diff_report.py ──► report/out/<date>/diff.json

policy_mapper/map_policy.py ──► suggestions CSV (never writes results/; human review required)
scripts/validate_catalogue.py + scripts/render_crosswalk.py ──► catalogue/crosswalk gates
```

- **Catalogue:** YAML + JSON Schema (`controls/schema/control.schema.json`), semantic checks in
  `engine/catalogue.py` (unique IDs, registered checks, no 2013 ISO clause drift, crosswalk
  reciprocity).
- **Scoring:** critical=4, high=3, medium=2, low=1; `score_pct = weighted_passed / weighted_applicable`
  (`na` and `error` excluded); stale evidence (>26 h default) downgrades `pass` → `partial`; an error
  is never a pass.
- **Report:** static Jinja2 HTML with inline CSS (`report/assets/report.css`), no JS, no external
  assets; deterministic for the same inputs; print-to-A4 styles included. Sections: cover,
  executive summary (headline, top findings, change vs previous snapshot, framework coverage,
  scope/limitations), per-theme scorecards, gap register, full control matrix + evidence appendix +
  provenance, trend (when ≥2 snapshots), methodology. Fixture runs show a prominent banner.

## Control catalogue

- [ISO/IEC 27001:2022 Annex A](controls/iso27001/) — 55 controls across A.5–A.8 (original technical
  paraphrases; no ISO text copied)
- [SOC 2 Trust Services Criteria](controls/soc2/) — 25 controls (CC1–CC9, A1 awareness)
- [India DPDP Act 2023 readiness](controls/dpdp/) — 15 controls (consent, notice, rights, breach,
  safeguards, consent manager, children's data, significant-fiduciary readiness)
- [NIST CSF 2.0](controls/nist_csf/) — 17 controls across GV/ID/PR/DE/RS/RC
- [Crosswalk](docs/crosswalk.md) — 36 rows covering ISO ↔ SOC 2 ↔ DPDP ↔ NIST CSF, including
  DPDP-specific obligations (consent, notice, rights, grievance, breach, consent manager, children's
  data); regenerated by `python scripts/render_crosswalk.py --write`

Validate: `python scripts/validate_catalogue.py` →
`OK: 112 controls, 36 crosswalk mappings, schema + semantics valid`.
Counting: `python scripts/validate_catalogue.py --count` →
`56 automated · 56 manual-evidence`.

## Connectors and permissions

| Source | What is read | Least-privilege policy |
|---|---|---|
| AWS IAM | users, MFA devices, access keys, attached policies, roles, account summary, password policy | [docs/aws-readonly-policy.json](docs/aws-readonly-policy.json) |
| AWS S3 | public access block, encryption, versioning, bucket policy, ACL | same policy |
| AWS CloudTrail | trails, logging status, log-file validation, selectors, org trail | same policy |
| AWS GuardDuty / Config (optional) | detectors/findings, recorders/rules | same policy |
| GitHub org/repo | org 2FA, repo visibility, default permissions, branch protection/rulesets, secret-scanning and Dependabot alerts | [docs/github-permissions.md](docs/github-permissions.md) |
| Google Workspace / Microsoft 365 | users, 2SV/MFA enrollment, admin role assignments, super-admin/global-admin counts | [docs/identity-permissions.md](docs/identity-permissions.md) |

No write permissions are requested. Evidence is sanitised before storage (`sanitize()` in
`connectors/base.py`: AWS keys, emails, ARNs and 40-char secrets redacted; identifiers hashed;
non-string counts and config dicts preserved). Envelope schema: [docs/evidence-schema.md](docs/evidence-schema.md).
Retention and handling: [evidence/README.md](evidence/README.md). Threat model:
[docs/threat-model.md](docs/threat-model.md).

## Daily snapshot and diff

`.github/workflows/daily-snapshot.yml` is an outline for the daily `30 21 * * *` (02:30 IST) run:
checkout → setup-python → install → collect (currently the offline fixture profile, with a commented
live-collection stub) → `scripts/build_all.sh` → `engine.diff` + `diff_report.py` → commit
`snapshots/` + `results/` → open/update a `grc-regression` GitHub Issue when new high/critical
failures appear → upload raw evidence as a 90-day Actions artifact (not committed).
`concurrency` prevents overlapping runs. The CI workflow (`.github/workflows/ci.yml`) runs catalogue
validation, checks `docs/crosswalk.md` is current, runs pytest, and performs an offline pipeline smoke
run on PRs/pushes.

**CI (`ci.yml`) is live and green on GitHub Actions** (run 2026-12-27 on `0xHarshdeep/grc-as-code`,
commit `b3280fd`). The scheduled `daily-snapshot.yml` outline has not fired yet (cron/issue-create
paths are unverified; only one snapshot, `snapshots/2026-12-27.json`, exists; trigger it manually
with `gh workflow run daily-snapshot.yml -R 0xHarshdeep/grc-as-code` to test it).

## Limitations and what was NOT run

- **No live account was connected.** All metrics above are from offline fixture profiles (`clean` and
  `demo`); live connector modes (AWS IAM/S3/CloudTrail/GuardDuty/Config, GitHub org/repo, Google
  Workspace, Microsoft 365) are implemented in `connectors/` but **not exercised against real APIs**,
  and the least-privilege policies are unvalidated against IAM Access Analyzer.
- **No live LLM call was made.** The policy mapper was only run with `--dry-run` and mocked tests;
  provider HTTP code paths were not tested against Ollama/OpenAI/Anthropic endpoints.
- **The scheduled daily workflow has not run yet.** `ci.yml` passed on GitHub Actions; the
  `daily-snapshot.yml` cron/issue-create path is untested and there is a single snapshot commit.
- **No PDF export.** `weasyprint` is not installed; `make report-pdf` prints a fallback instruction to
  print from the browser. The report has A4 print CSS.
- **Only 32 of 57 check functions are referenced by the current catalogue** (e.g. several
  GuardDuty/Config/GWS/M365 checks exist in `checks/` but no catalogue control uses them yet).
- **Report screenshots are not committed** (no fake PNGs); open
  `report/out/2026-12-27/index.html` locally or regenerate with `make demo`.
- **Manual controls** (56) return `na` (“manual evidence required”) until human evidence is uploaded;
  they are excluded from the weighted score.
- **DPDP wording** is a technical readiness checklist, not legal advice; verify current DPDP Rules
  status on the official MeitY / DPDP portal.
- **LLM policy mapping** is suggestions only: it never changes `results/`, never sets a status, and
  every row requires human review (`reviewer_decision`).

## Roadmap

See [docs/roadmap.md](docs/roadmap.md) for what is done, implemented-but-untested-live, and not built
(PDF export, live collector orchestration, reviewer UI, scheduled workflow execution).

## License

Code MIT; documentation CC-BY-4.0 (see [LICENSE](LICENSE)). Control titles/intents/remediation text
are original paraphrases; ISO, SOC 2, NIST and DPDP texts are not reproduced. “SOC 2” is a trademark of
AICPA; NIST CSF is a U.S. government work.
