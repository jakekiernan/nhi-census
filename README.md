# nhi-census

Non-human identities — IAM users, roles, service accounts, GitHub Apps, deploy keys, PATs, and API tokens — accumulate faster than humans do, and they often have no owner, stale keys, or admin rights. **nhi-census** is a read-only Go CLI that inventories those identities across AWS, GCP, GitHub, and Okta, links each one to an owner, and flags governance risk. It never writes to or changes a cloud or SaaS resource.

## 30-second quickstart

```bash
git clone https://github.com/jakekiernan/nhi-census.git
cd nhi-census
make demo
```

`make demo` builds the CLI, scans a synthetic inventory, and writes reports under `demo-out/`. No cloud credentials are required.

Open `demo-out/report.html` in a browser. The HTML report includes an OWASP NHI Top 10 scorecard and an OIDC blast-radius table fed by the synthetic actiontrust SARIF fixture. Other artifacts: `census.json`, `identities.csv`, `findings.csv`, `census.sarif`, and `census.db`.

## Example output

```
nhi-census run 20261215T000000Z-e517e5d8
collectors: demo
identities: 17
unowned:    3
findings:   31 (critical=5 high=18 medium=8 low=0)
owasp open: 6 of 6 mapped categories

top findings:
  [CRITICAL] NHI-004  admin-breakglass  Admin or wildcard permissions
  [CRITICAL] NHI-004  wildcard-s3  Admin or wildcard permissions
  [CRITICAL] NHI-004  orphan-sa  Admin or wildcard permissions
  [CRITICAL] NHI-004  billing-sync  Admin or wildcard permissions
  [CRITICAL] NHI-004  payments-deploy  Admin or wildcard permissions
  [HIGH] NHI-001  legacy-batch  Identity has no owner
  [HIGH] NHI-003  legacy-batch  Long-lived static credential
```

![HTML report from make demo](docs/images/html-report.png)

## Architecture

```mermaid
flowchart LR
  CLI[CLI scan / report / diff] --> ORCH[Census orchestrator]
  ORCH --> COL[Collector interface]
  COL --> DEMO[Demo fixtures]
  COL --> AWS[AWS IAM]
  COL --> GCP[GCP IAM]
  COL --> GH[GitHub org]
  COL --> OKTA[Okta]
  ORCH --> OWN[Ownership resolver]
  ORCH --> RISK[Risk rules]
  ORCH --> DB[(SQLite)]
  DB --> RPT[Terminal / CSV / JSON / HTML / SARIF]
```

## Ownership

Resolution order:

1. Explicit tags or labels (`owner`, `team`, and configurable keys)
2. YAML mapping file (`fixtures/demo/owners.yaml` in demo mode)
3. Creator from audit logs, when a collector can read them
4. `unowned`

## Risk rules

| ID | Severity | OWASP NHI Top 10 (2025) | Rule |
| --- | --- | --- | --- |
| NHI-001 | high | NHI1 Improper Offboarding | No owner |
| NHI-002 | medium | NHI1 Improper Offboarding | Stale: unused for 90+ days (configurable) |
| NHI-003 | high | NHI7 Long-Lived Secrets | Active static credential older than N days (default 90) |
| NHI-004 | critical | NHI5 Overprivileged NHI | Admin or wildcard permissions |
| NHI-005 | medium | NHI7 Long-Lived Secrets | More than one active access key or service-account key |
| NHI-006 | high | NHI3 Vulnerable Third-Party NHI | Cross-account or external trust |
| NHI-007 | high | NHI6 Insecure Cloud Deployment Configurations | GitHub Actions OIDC trust without repo/branch conditions, plus findings imported from a local actiontrust SARIF file |
| NHI-008 | high | NHI1 Improper Offboarding | Resolved owner matches a local leaver feed |
| NHI-009 | medium | NHI10 Human Use of NHI | Identity tags mark human or interactive use (`human_use`, `human-use`, or `interactive`) |

`--leavers` reads a local YAML file. `--actiontrust-sarif` reads a local SARIF 2.1.0 file whose driver name is `actiontrust`. Neither flag calls a remote API. Demo mode loads `fixtures/demo/leavers.yaml` and `fixtures/demo/actiontrust.sarif`.

OWASP categories with no mapped census rule (NHI2, NHI4, NHI8, NHI9) appear on the HTML scorecard as `unmapped`.

## Collectors and permissions

| Platform | What it inventories | Read access |
| --- | --- | --- |
| Demo fixtures | Synthetic AWS, GCP, GitHub, and Okta identities | Local files only |
| AWS IAM | Users with access keys, key age and last used, roles, trust policies, attached and inline policies | [docs/permissions/aws-readonly.json](docs/permissions/aws-readonly.json) |
| GCP IAM | Service accounts, user-managed keys and key age, project IAM bindings | [docs/permissions/gcp.md](docs/permissions/gcp.md) |
| GitHub org | Apps, deploy keys, fine-grained PATs, classic PATs on SAML SSO orgs, Actions OIDC subject customization | [docs/permissions/github.md](docs/permissions/github.md) |
| Okta | API tokens, OAuth service apps and scopes | [docs/permissions/okta.md](docs/permissions/okta.md) |

Classic GitHub PATs that are not SSO-authorized are not visible through org APIs. The census under-counts them.

## Live scans

`make demo` writes `bin/nhi-census`. Use that binary, or put it on `PATH`.

```bash
make build
./bin/nhi-census scan --collectors aws --owners fixtures/demo/owners.yaml --leavers fixtures/demo/leavers.yaml --actiontrust-sarif fixtures/demo/actiontrust.sarif --out-dir out
./bin/nhi-census scan --collectors gcp --gcp-project synth-prod --out-dir out
GITHUB_TOKEN=... ./bin/nhi-census scan --collectors github --github-org examplecorp --out-dir out
OKTA_ORG_URL=https://examplecorp.okta.com OKTA_API_TOKEN=... ./bin/nhi-census scan --collectors okta --out-dir out
./bin/nhi-census diff --from yesterday/census.db --to out/census.db
```

`--stale-days` and `--max-key-age-days` default to 90.

## Development

```bash
go test ./...
golangci-lint run ./...
make demo
```

CI runs tests, coverage, `make demo`, golangci-lint, and govulncheck. Tests use fixtures only; they do not call live APIs.

## Roadmap

- Azure / Entra ID service principals and app registrations
- Kubernetes service accounts
- HashiCorp Vault auth methods and tokens

## License

Apache-2.0. See [LICENSE](LICENSE).
