# Roadmap

This repository implements the GRC-as-Code project scope:

- **Done:** 112-control YAML catalogue (ISO/IEC 27001:2022 A5–A8, SOC 2 TSC,
  India DPDP Act 2023 readiness, NIST CSF 2.0), crosswalk (36 rows across four
  frameworks, generated docs), read-only connectors with offline fixtures,
  57 check functions, deterministic evaluator with freshness and scoring,
  compact snapshots + diff, static self-contained HTML report, daily diff
  report, optional LLM policy-document mapper with dry-run, CI + daily
  snapshot workflow outlines, tests.
- **Implemented but not exercised live:** live connector modes for AWS IAM/S3/
  CloudTrail/GuardDuty/Config, GitHub org/repo, Google Workspace and Microsoft
  365 (no accounts were connected; offline fixtures were used).
- **Not built:** PDF export via `weasyprint` (use browser Print → PDF from
  `report/out/<date>/index.html`), live `scripts/collect_all.py` orchestration
  (offline collection is `scripts/demo_collect.py`), policy-mapping reviewer UI
  (CSV is edited by hand), and scheduled GitHub Actions runs (workflow files
  are outlines; cron has not executed).

See the project roadmap in `README.md` for the architecture and limitations.
