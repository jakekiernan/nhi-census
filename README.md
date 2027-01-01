# nhi-census

Non-human identities — IAM users, roles, service accounts, GitHub Apps, deploy keys, PATs, and API tokens — accumulate faster than humans do, and they often have no owner, stale keys, or admin rights. **nhi-census** is a read-only Go CLI that inventories those identities, links each one to an owner, and flags governance risk. It never writes to or changes a cloud or SaaS resource.

`--demo` runs the full pipeline offline on synthetic fixtures. A live AWS IAM collector is also available and uses only read APIs. GCP, GitHub, and Okta collectors land in later pull requests.

## 30-second quickstart

```bash
git clone https://github.com/jakekiernan/nhi-census.git
cd nhi-census
make demo
```

`make demo` builds the CLI, scans the synthetic inventory, and writes reports under `demo-out/`. No cloud credentials are required.

Open `demo-out/report.html` in a browser. Other artifacts: `census.json`, `identities.csv`, `findings.csv`, `census.sarif`, and `census.db`.

## Example output

```
nhi-census run 20261215T000000Z-8982aa67
collectors: demo
identities: 15
unowned:    3
findings:   25 (critical=4 high=14 medium=7 low=0)

top findings:
  [CRITICAL] NHI-004  admin-breakglass  Admin or wildcard permissions
  [CRITICAL] NHI-004  wildcard-s3  Admin or wildcard permissions
  [CRITICAL] NHI-004  orphan-sa  Admin or wildcard permissions
  [CRITICAL] NHI-004  billing-sync  Admin or wildcard permissions
  [HIGH] NHI-001  legacy-batch  Identity has no owner
  [HIGH] NHI-003  legacy-batch  Long-lived static credential
```

![HTML report from make demo](docs/images/html-report.png)

## Architecture

```mermaid
flowchart LR
  CLI[CLI scan / report] --> ORCH[Census orchestrator]
  ORCH --> COL[Collector interface]
  COL --> DEMO[Demo fixtures]
  COL -.-> AWS[AWS IAM]
  COL -.-> GCP[GCP IAM]
  COL -.-> GH[GitHub org]
  COL -.-> OKTA[Okta]
  ORCH --> OWN[Ownership resolver]
  ORCH --> RISK[Risk rules]
  ORCH --> DB[(SQLite)]
  DB --> RPT[Terminal / CSV / JSON / HTML / SARIF]
```

Dashed collectors are planned for later milestones. Demo and AWS collectors work today.

## Ownership

Resolution order:

1. Explicit tags or labels (`owner`, `team`, and configurable keys)
2. YAML mapping file (`fixtures/demo/owners.yaml` in demo mode)
3. Creator from audit logs, when a collector can read them
4. `unowned`

## Risk rules

| ID | Severity | Rule |
| --- | --- | --- |
| NHI-001 | high | No owner |
| NHI-002 | medium | Stale: unused for 90+ days (configurable) |
| NHI-003 | high | Active static credential older than N days (default 90) |
| NHI-004 | critical | Admin or wildcard permissions |
| NHI-005 | medium | More than one active access key or service-account key |
| NHI-006 | high | Cross-account or external trust |
| NHI-007 | high | GitHub Actions OIDC trust without repo/branch conditions |

## Collectors and permissions

Live collectors are not in this milestone. The intended least-privilege read permissions will be documented with each collector:

| Platform | Status | Read access |
| --- | --- | --- |
| Demo fixtures | Available | Local files only |
| AWS IAM | Available | See [docs/permissions/aws-readonly.json](docs/permissions/aws-readonly.json): IAM Get/List, `sts:GetCallerIdentity`, optional `cloudtrail:LookupEvents` |
| GCP IAM | Planned | Service account viewer + project `getIamPolicy` |
| GitHub org | Planned | Read-only org/repo administration scopes |
| Okta | Planned | Read-only API token and app scopes |

Live AWS scan (credentials from the standard AWS chain):

```bash
nhi-census scan --collectors aws --owners owners.yaml --out-dir out
```

## Commands

```bash
nhi-census scan --demo --out-dir out --db out/census.db
nhi-census report --db out/census.db --out-dir out
nhi-census version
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

- AWS, GCP, GitHub, and Okta collectors
- `diff` of two runs
- Azure / Entra ID
- Kubernetes service accounts
- HashiCorp Vault

## License

Apache-2.0. See [LICENSE](LICENSE).
