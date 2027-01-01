# GCP read-only permissions

Grant a custom role on each scanned project with:

- `iam.serviceAccounts.list`
- `iam.serviceAccounts.get`
- `iam.serviceAccountKeys.list`
- `resourcemanager.projects.get`
- `resourcemanager.projects.getIamPolicy`

`roles/iam.serviceAccountViewer` covers service accounts and keys but not project `getIamPolicy`. Pair it with a custom role that adds `resourcemanager.projects.getIamPolicy`, or use `roles/iam.securityReviewer` if a broader review role is acceptable.

The collector requests the `cloud-platform.read-only` OAuth scope. It lists user-managed keys only (`keyTypes=USER_MANAGED`). Key private material is never requested.

`getIamPolicy` is an HTTP POST that reads policy. The GCP HTTP client allows POST only when the path ends in `:getIamPolicy`.
