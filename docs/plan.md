# nhi-census plan

Read-only Go CLI that inventories non-human identities (NHIs) across AWS, GCP, GitHub, and Okta, links each identity to an owner, and flags governance risk. This document is the v1 scope, architecture, threat model, and milestone plan. Implementation follows it; later docs (`docs/design.md`, README) describe what actually shipped.

## Scope

**In v1**

- Strictly read-only collectors. The process never creates, updates, deletes, disables, or rotates any cloud or SaaS resource.
- Collectors: AWS IAM, GCP IAM, GitHub organization, Okta.
- Normalized `Identity` records persisted in SQLite.
- Ownership resolution: explicit tags/labels, then a YAML mapping file, then creator from audit logs where the collector can read them, else `unowned`.
- Risk rules with stable IDs, severity, and remediation text.
- Output: terminal summary, CSV, JSON, single-file static HTML, SARIF 2.1.0.
- `diff` of two runs, highlighting new risky identities.
- `--demo` / fixture mode that runs fully offline with synthetic data. CI never calls live APIs.

**Out of v1 (roadmap)**

- Azure / Entra ID service principals and app registrations
- Kubernetes service accounts
- HashiCorp Vault auth methods and tokens
- Continuous scanning, ticketing, or any write-back / auto-remediation

**Non-goals**

- Acting as a secrets manager or storing credential *values* (only metadata: IDs, ages, last-used, status)
- Replacing CSPM products; this is an inventory and ownership census
- Using employer, customer, or production data. Fixtures are synthetic.

## Architecture

```
CLI (scan | report | diff | version)
        |
        v
 +------+-------+     +------------------+
 | Orchestrator |---->| Ownership resolver|
 +------+-------+     +------------------+
        |
        | Collector interface (one per platform)
        v
 +------+------+------+------+------+
 | demo | AWS  | GCP  | GH   | Okta |
 +------+------+------+------+------+
        |
        | []Identity
        v
 +------+-------+     +------------------+
 | SQLite store |---->| Risk engine      |
 +------+-------+     +------------------+
        |
        v
 Reporters: terminal, CSV, JSON, HTML, SARIF
```

- `cmd/nhi-census`: process entry.
- `internal/cli`: cobra commands and flag validation.
- `internal/model`: Identity, Credential, Finding, Run.
- `internal/collect`: `Collector` interface; platform packages implement it.
- `internal/owner`: priority-ordered ownership resolution.
- `internal/risk`: table-driven rules over a completed inventory.
- `internal/store`: SQLite schema and queries (`modernc.org/sqlite`, no CGO).
- `internal/report`: formatters.
- `internal/diff`: compare two stored runs.
- `internal/readonly`: HTTP transport that rejects mutating methods on REST APIs.

Collectors depend on narrow client interfaces. Production clients wrap official SDKs or HTTPS. Tests inject fixture clients. Demo mode uses a collector that loads embedded synthetic identities and never opens a network socket.

## Data model

`Identity` (normalized):

| Field | Meaning |
| --- | --- |
| `platform` | `aws`, `gcp`, `github`, `okta`, `demo` |
| `id` | Stable census ID: `{platform}:{account}:{type}:{native_id}` |
| `native_id` | ARN, email, node ID, or Okta ID |
| `type` | e.g. `iam_user`, `iam_role`, `service_account`, `github_app`, `deploy_key`, `pat`, `oidc_trust`, `api_token`, `oauth_app` |
| `name` | Display name |
| `account` | AWS account, GCP project, GitHub org, Okta org |
| `created` | Creation timestamp if the API exposes it |
| `last_used` | Last authentication or last credential use |
| `credentials[]` | Metadata only: id, type, status, created, last_used, expires |
| `permissions` | Summary: admin/wildcard flags, policy names, scopes, trust principals |
| `owner` | Resolved owner string |
| `owner_source` | `tag`, `mapping`, `audit`, `unowned` |
| `tags` | Platform tags/labels |

Credential *secrets* are never requested. AWS `ListAccessKeys` returns key IDs, not secret keys. GCP key list returns key IDs and public metadata. GitHub and Okta list token metadata, not token values.

## Threat model summary

Assets: cloud/SaaS read credentials used by the operator; the local SQLite inventory; HTML/CSV/JSON/SARIF reports (they contain identity metadata, account IDs, and policy summaries).

Trust boundary: the operator's workstation or CI runner. nhi-census is a local CLI, not a multi-tenant service.

| Threat | Mitigation |
| --- | --- |
| Tool is used to change IAM or SaaS state | Collectors call only documented read APIs. REST transport allows GET/HEAD only. AWS client allowlists read actions. No write helpers in collector packages. |
| Over-privileged scan role | Docs publish least-privilege read policies/roles/scopes. Recommend a dedicated audit principal. |
| Credential leakage via reports or logs | Never fetch secret values. Redact Authorization headers in debug logs. Reports contain metadata only. |
| Supply-chain compromise of CI | Actions pinned by full commit SHA. Least-privilege `permissions:`. `govulncheck` on the module graph. Dependabot for modules and Actions. |
| Fixture/demo accidentally hitting the network | `--demo` uses the demo collector only. Tests fail if a collector transport is invoked without a fixture. |
| HTML report XSS from identity names | HTML encoder on all interpolated fields. No `innerHTML` of untrusted strings. Report is a local file, not a served app. |
| SQLite injection | Parameterized queries only. |
| Confused deputy / SSRF via collector config | Base URLs are fixed per platform (plus explicit Okta org URL / GitHub API URL flags). No user-controlled redirect following to arbitrary hosts without the same allowlist. |

Residual risk: a stolen read-only audit credential still discloses the identity inventory. Operators should treat scan output as sensitive. Classic GitHub PATs are often invisible to org APIs; the census will under-count them and docs say so.

## Key design tradeoffs

1. **SQLite over a server database.** A census is a point-in-time artifact an engineer can copy and diff. SQLite keeps `diff` and offline demo simple. Tradeoff: not a shared multi-user store.

2. **Pure-Go SQLite (`modernc.org/sqlite`) over CGO.** Cross-compilation and distroless images stay simple. Tradeoff: slightly slower than `mattn/go-sqlite3`, irrelevant at inventory scale.

3. **Normalized model over platform-native dumps.** Risk rules and ownership stay vendor-neutral. Tradeoff: some platform detail is summarized; raw trust policies and scopes are retained in `permissions` JSON for the report.

4. **Fixture clients over live API tests in CI.** Reproducible, no secrets in GitHub Actions, no accidental writes. Tradeoff: fixtures can drift from real APIs; collector code stays close to official SDK types and docs list required permissions.

5. **Read-only HTTP guard plus code review, not a custom AWS signer sandbox.** AWS APIs are POST-with-Action; a method filter is not enough. The AWS collector allowlists IAM/STS/CloudTrail read operations. Tradeoff: allowlist must be updated if a new read call is added.

6. **Ownership heuristics, not a CMDB integration.** Tags beat a mapping file beat audit creator beat unowned. Tradeoff: audit creator is often a human who has left; mapping file is the operational source of truth when tags are missing.

7. **Static single-file HTML.** Works offline, easy to attach to a ticket, no JS supply chain. Tradeoff: large inventories make a big file; v1 targets thousands of identities, not millions.

8. **No auto-remediation.** A scanner that can disable keys becomes an attack tool if compromised. Remediation stays in the finding text.

## Milestones

Each milestone is one pull request.

1. **Skeleton, data model, demo mode, HTML report.** Module layout, SQLite schema, ownership resolver, risk engine, all report formats, `--demo`, `make demo`, CI, docs skeleton.
2. **AWS collector + rules.** IAM users, keys, roles, trust policies, attached/inline policies. Least-privilege policy JSON. Fixture tests, including negative cases (wildcard admin, cross-account trust, dual keys).
3. **GCP + GitHub collectors.** Service accounts, user-managed keys, project IAM bindings; GitHub Apps, deploy keys, visible PATs, Actions OIDC trust. Documented roles and scopes.
4. **Okta collector, `diff`, release.** API tokens, OAuth service apps and scopes. Diff of two runs. GoReleaser, Dockerfile, SECURITY.md, CONTRIBUTING.md, blog post.

## Permissions posture (to be documented exactly in README)

- AWS: IAM Get/List on users, roles, policies, access keys; `sts:GetCallerIdentity`; optional `cloudtrail:LookupEvents` for creator attribution.
- GCP: `roles/iam.serviceAccountViewer` plus `resourcemanager.projects.getIamPolicy` (custom role preferred over broad `securityReviewer` when possible).
- GitHub: fine-grained PAT or GitHub App with read-only Administration, Members, and Organization permissions as required by each endpoint; classic scopes documented as fallback.
- Okta: read-only admin role or API token limited to `okta.apps.read`, `okta.apiTokens.read` (or equivalent admin read scopes). Token values are never returned by list APIs.

## Quality bar

- `gofmt`, `golangci-lint` with warnings denied
- Table-driven unit tests and integration tests against fixtures
- Negative security tests: mutating HTTP rejected, demo makes no network calls, HTML escaping, unowned/stale/admin rules fire
- Coverage reported in CI
- `make demo` offline end to end
- Docs claim only what the binary does
