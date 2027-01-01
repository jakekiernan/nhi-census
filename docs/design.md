# Design

nhi-census is a local, read-only CLI. It collects non-human identities, normalizes them, resolves owners, evaluates risk rules, stores a point-in-time run in SQLite, and writes reports.

## Pipeline

1. **Collect.** Each platform implements `collect.Collector`. Demo mode loads `fixtures/demo/identities.json` and does not open a network connection.
2. **Normalize.** Collectors emit `model.Identity` records. Credential secret values are never requested or stored.
3. **Own.** `owner.Resolver` applies tags, then the YAML mapping, then audit creator, else `unowned`.
4. **Score.** `risk.Evaluate` runs rules NHI-001 through NHI-009 and maps each finding to an OWASP NHI Top 10 (2025) ID. An optional local leaver feed drives NHI-008. Tag keys `human_use`, `human-use`, and `interactive` drive NHI-009.
5. **Import.** An optional local actiontrust SARIF 2.1.0 file is folded into NHI-007. The importer reads the file only; it does not invoke actiontrust or any cloud API.
6. **Store.** `store.DB` writes the run, identities, credentials, and findings to SQLite using parameterized queries.
7. **Report.** Terminal summary, CSV, JSON, single-file HTML, and SARIF 2.1.0. The HTML report includes an OWASP NHI Top 10 scorecard and an OIDC blast-radius table for imported actiontrust findings.

## Data model

See `internal/model/identity.go`.

| Record | Role |
| --- | --- |
| `Identity` | One NHI: platform, native ID, type, timestamps, credentials, permissions summary, owner |
| `Credential` | Key or token metadata: ID, type, status, created, last used, expiry |
| `Finding` | Rule hit with severity and remediation |
| `Run` | One scan: ID, timestamps, collectors, demo flag |

Census ID format: `{platform}:{account}:{type}:{native_id}`.

SQLite tables: `runs`, `identities`, `credentials`, `findings`. Nested credential loads happen after the identity result set is closed so a single-connection SQLite handle cannot deadlock.

## Read-only controls

- REST transport (`internal/readonly`) rejects methods other than GET and HEAD.
- AWS action allowlist (`readonly.AllowAWSAction`) rejects mutating IAM APIs.
- Demo collector reads local JSON only.
- The CLI has no apply, delete, or rotate commands.

## Ownership mapping

```yaml
tag_keys: [owner, team]
identities:
  - platform: okta
    name: terraform-cloud
    owner: infrastructure
rules:
  - platform: github
    name_prefix: prod-
    owner: release-engineering
```

## HTML report

The report is one static file with embedded CSS and a small sorter. Identity names and finding text are rendered through `html/template`, which escapes HTML. The file is meant to be opened locally, not served as an application. The scorecard lists NHI1 through NHI10 with mapped census rules, finding counts, and status `open`, `clear`, or `unmapped`. The blast-radius table lists imported actiontrust rule IDs, workflow, job, role ARN, permission class, and the matched census identity.

## Testing

Unit tests cover ownership priority, each risk rule (positive and negative), leaver-feed matching, actiontrust SARIF import, OWASP scorecard status, SQLite round-trip, HTML escaping, and the read-only transport. `internal/cli` runs `scan --demo` end to end against fixtures. CI does not call live APIs.

## Current milestone

## AWS collector

`internal/collect/aws` lists IAM users and roles, access-key metadata, attached and inline policies, and role trust documents. Policy documents are parsed for admin/wildcard actions. Trust documents are parsed for external principals and GitHub OIDC subject conditions. CloudTrail `LookupEvents` is best-effort creator attribution; a missing permission does not fail the scan.

The SDK client checks `readonly.AllowAWSAction` before every call. Least-privilege policy JSON is in `docs/permissions/aws-readonly.json`.

## GCP collector

Lists service accounts and user-managed keys over HTTPS GET. Project IAM bindings come from `projects.getIamPolicy`, a read that uses POST. The GCP HTTP client allows that POST and refuses other mutating calls. `roles/owner` and `roles/editor` are treated as admin.

## GitHub collector

Lists org App installations, deploy keys, fine-grained PATs, SSO credential authorizations for classic PATs, and per-repo Actions OIDC subject customization. Default OIDC subject claims include repo and ref, so they are not flagged. A custom subject that omits repo or ref/environment is unconstrained. Classic PATs outside SAML SSO orgs are not visible.

## Okta collector

Lists API token metadata and active apps. Apps without the `client_credentials` grant are skipped. App grants become scopes; `*.manage` scopes are treated as admin. Token values are never returned by the list API.

## Diff

`nhi-census diff --from old.db --to new.db` loads the latest run from each database and reports added or removed identities, added or removed findings, and new risky identities.
