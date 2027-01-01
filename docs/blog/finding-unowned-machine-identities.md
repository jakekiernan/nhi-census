# Finding unowned machine identities

I have spent a lot of time in IAM, and the identities that worry me most are the ones nobody can name. A human account usually has a manager, a ticket, and a last login. A CI user, a vendor role, or a leftover service-account key often has none of those. When something goes wrong, the first question is still "who owns this?" and the honest answer is too often "we are not sure."

That is the problem I built nhi-census to make visible.

## Sprawl is a governance problem first

Non-human identities multiply because creating them is cheap. A pipeline needs a key. A SaaS integration needs a token. A break-glass role needs a trust policy. Each grant is reasonable in isolation. Together they become an inventory nobody reviews.

The failure mode is not only stolen credentials. It is also:

- keys that have not been used in months and still work
- roles that trust another account or a CI system with no repository condition
- admin or wildcard policies attached because they were the fastest way to unblock a deploy
- two active keys on one user because rotation started and never finished

If you cannot list those identities and point at an owner, you cannot rotate, retire, or even ask the right person.

## Ownership has to be boring and ordered

I do not trust a single source of ownership. Tags are best when teams actually set them. A mapping file is the operational override when tags are missing or wrong. Audit logs can tell you who created an identity, which is useful and also incomplete: the creator may have left, and creation is not the same as ongoing ownership.

So the census uses a fixed order:

1. explicit owner or team tags
2. a YAML mapping file
3. creator from audit logs, when the collector can read them
4. unowned

Unowned is a finding, not a blank cell. The point of the report is to make that list short enough to work through.

## Read-only is a design constraint

A scanner that can disable keys is a scanner that can be turned into an attack tool. nhi-census only reads. Remediation stays in the finding text: assign an owner, rotate the credential, narrow the trust policy. The operator decides what to change, with a change process, after looking at the evidence.

That constraint also keeps the required permissions small. Each collector documents the Get/List calls it needs. If a permission is optional, like CloudTrail lookup for creator attribution, the scan still completes without it.

## What I want a hiring manager to see

I care less about a dashboard and more about a repeatable census:

- one normalized record per machine identity
- a stable owner source
- rules with IDs, severity, and a concrete next step
- a diff that shows what became risky since the last run
- an offline demo so the tool can be evaluated without handing it production credentials

Machine identity governance is not a one-time cleanup. It is a habit of knowing what exists, who owns it, and what changed. nhi-census is the smallest tool I would want on a laptop to start that habit.
