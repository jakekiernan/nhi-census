# Okta read-only permissions

Use a dedicated admin with a read-only role, or an API token created by that admin.

| Inventory | Endpoint | Access |
| --- | --- | --- |
| API tokens | `GET /api/v1/api-tokens` | Super admin or a custom role that can read API tokens. Token values are not returned. |
| Apps | `GET /api/v1/apps` | `okta.apps.read` |
| App grants / scopes | `GET /api/v1/apps/{id}/grants` | `okta.apps.read` |

Set `OKTA_ORG_URL` (for example `https://examplecorp.okta.com`) and `OKTA_API_TOKEN`. The collector sends only GET requests with the `SSWS` scheme.

Only OAuth apps that include the `client_credentials` grant are treated as service apps. Interactive apps are skipped.
