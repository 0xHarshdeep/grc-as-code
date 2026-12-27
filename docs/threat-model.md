# Threat model

Scope: the offline GRC-as-Code pipeline in this repository (catalogue → evidence
collection → checks → results/snapshots → report). It is a readiness tool, not
an enforcement point; it does not hold production credentials beyond the
read-only connector credentials a user configures.

## Assets

1. **Raw evidence** — account/org configuration metadata. Sensitive because it
   reveals misconfigurations, account identifiers and possibly user/role ids.
2. **Connector credentials** — AWS role/profile, GitHub token, Google
   Workspace service-account key, Microsoft Graph token.
3. **Results, snapshots and reports** — findings and remediation text; these
   are intended to be publishable for the demo but could expose live posture.
4. **Control catalogue and crosswalk** — integrity matters: a wrong check or
   missing control silently produces false assurance.
5. **Policy documents and LLM output** — may contain personal data or
   confidential clauses; LLM suggestions are untrusted until reviewed.

## Trust boundaries

| Boundary | Data crossing | Controls |
|---|---|---|
| Cloud/SaaS API → connector | read-only config metadata | least-privilege read-only scopes; no object content, no secrets; explicit `calls` log in envelope |
| Connector → evidence file | sanitised envelope | `sanitize()` on every write (keys/emails/ARNs/40-char secrets); `hash_id()` for identifiers; fixture/live label (`is_fixture`) |
| Evidence → evaluator | JSON only | pure check functions; no network/FS access from checks; errors become `error`, never `pass`; stale evidence downgrades `pass` to `partial` |
| Evaluator → report | results + snapshots | deterministic Jinja2 autoescaping; CSS inlined; no JS, no external URLs; sanitised again at render; gaps must have owner/remediation/evidence_ref |
| Policy file → LLM provider | policy chunk + candidate controls | offline `--dry-run`; Ollama local option; explicit API-key gate for remote providers; strict JSON validation; verbatim-excerpt check; unknown ids rejected; `--never-results` guarantee (mapper has no write path into `results/`) |
| Snapshot commit → GitHub Actions | results/snapshots only | raw evidence uploaded as 90-day artifact, not committed; `contents: write` only in daily workflow; OIDC preferred over static AWS keys |

## Threats and mitigations

- **Secret leakage into evidence or report.** Mitigated by regex/key-name
  sanitisation, 40-char token redaction, identifier hashing, and a second
  sanitisation pass in `report/build_report.py`. Tested in
  `tests/test_sanitize.py` and `tests/test_report.py`.
- **Over-privileged connectors.** Connectors use read-only list/get calls
  (`iam:List*`, `s3:Get*`, `cloudtrail:Describe*`, GitHub `GET`, Workspace
  `*.readonly`, Graph read). No write scopes are requested. Live connector
  modes are implemented but were not exercised against real accounts in this
  build (see README "What was NOT run").
- **False pass from missing or malformed evidence.** Every check is tested on
  empty evidence and must return `na`/`error`/`fail`, never `pass`.
  `aws_iam.root_no_access_keys` was fixed to return `error` when the field is
  absent. A check exception is caught and recorded as `error`; manual controls
  only return `na` ("manual evidence required"). Missing evidence source ⇒
  `error`. Stale evidence (> 26 h default) downgrades `pass` to `partial`.
- **Report injection / XSS.** The report is static HTML with Jinja2
  autoescaping enabled for all templates; no user data is inserted with
  `|safe`; CSS is inlined from a local file; there is no script tag and no
  external resource.
- **Prompt injection / hallucination in the policy mapper.** The mapper only
  returns suggestions: it validates `control_id` against the catalogue and the
  candidate list, requires excerpts to match the chunk verbatim (whitespace-
  normalised), rejects invalid mapping types, and marks confidence < 0.7 and
  automated controls `needs_human_review=true`. It never modifies
  `results/` or sets a status. Remote providers require explicit API keys;
  policies containing personal data should use local Ollama or redaction.
- **Tampering with results or catalogue.** Catalogue schema + semantic
  validation (`scripts/validate_catalogue.py`) and crosswalk reciprocity tests
  run in CI. Snapshots are small JSON committed daily; evidence hashes in
  each result let reviewers detect changed raw evidence.
- **Supply chain.** Runtime dependencies are limited to PyYAML, Jinja2,
  jsonschema and pytest (test-only). No OCR/PDF/JS assets; PDF policy input
  uses local `pdftotext` when available. GitHub Actions pin major versions
  (`actions/checkout@v4`, `actions/setup-python@v5`, `actions/upload-artifact@v4`).
- **Data retention.** Live raw evidence is an ephemeral CI artifact (90 days)
  and is not committed; fixture evidence is clearly labelled and safe to
  publish. See `evidence/README.md`.
- **DPDP/legal accuracy.** Control wording is an original technical readiness
  paraphrase, not legal advice; DPDP Rules status must be verified on the
  official MeitY / DPDP portal. Controls are marked manual where human
  evidence is required.

## Out of scope / residual risks

- No live cloud/SaaS account was connected in this build, so live connector
  code paths and least-privilege policies have not been validated against real
  APIs. Treat live mode as untested until run with least-privilege credentials.
- The tool cannot prove that human-uploaded manual evidence is authentic;
  reviewer sign-off is a process control.
- If a user pastes live evidence or policy text into a remote LLM provider,
  that provider's data-handling terms apply; the mapper does not redact policy
  text automatically.
- The daily workflow outline commits snapshots with a token holding
  `contents: write`; restrict branch protection and use a dedicated bot
  identity when enabling it on a real fork.
