# GitHub read-only permissions

Use a fine-grained personal access token or GitHub App installation token with read access to the organization.

| Inventory | Endpoint | Permission |
| --- | --- | --- |
| GitHub Apps | `GET /orgs/{org}/installations` | Organization administration: read, or classic `admin:org` |
| Repositories | `GET /orgs/{org}/repos` | Metadata: read |
| Deploy keys | `GET /repos/{owner}/{repo}/keys` | Administration: read |
| Fine-grained PATs | `GET /orgs/{org}/personal-access-tokens` | Organization personal access tokens: read |
| Classic PATs | `GET /orgs/{org}/credential-authorizations` | Organization administration: read; SAML SSO orgs only |
| Actions OIDC subject | `GET /repos/{owner}/{repo}/actions/oidc/customization/sub` | Actions: read |

Classic PATs that are not SSO-authorized are not visible through GitHub org APIs. The census will under-count them; that limitation is intentional and documented.

Set `GITHUB_TOKEN` and pass `--github-org`. The collector sends only GET requests.
