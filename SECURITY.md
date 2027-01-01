# Security policy

## Read-only guarantee

nhi-census is an inventory tool. It must never create, update, delete, disable, or rotate cloud or SaaS resources. Collectors are limited to documented read APIs. REST calls go through a transport that allows only GET and HEAD. AWS actions are allowlisted to read operations.

If you find a code path that can mutate remote state, treat it as a vulnerability.

## Reporting a vulnerability

Please do not open a public issue for security reports. Email the maintainer via the address on the GitHub profile for [jakekiernan](https://github.com/jakekiernan), or use GitHub private vulnerability reporting if it is enabled on this repository.

Include:

- A description of the issue and its impact
- Steps to reproduce
- Affected version or commit

You should receive an acknowledgement within seven days.

## Scope

In scope: the CLI, collectors, report generation, CI configuration, and dependency handling.

Out of scope: findings that require the operator to grant the scan principal write permissions, or reports that contain identity metadata the operator asked the tool to collect.

## Handling scan output

Census databases and reports list identity names, account IDs, policy summaries, and owners. They do not contain credential secret values. Treat the output as sensitive inventory data.

## Supported versions

The latest commit on `main` is the supported line until tagged releases exist.
