# Validation of network rules

Every network rule of a RITM gets its own result and its own report. Nobody has to start it: it runs about a minute after the
ticket was read, and again whenever something changes that the result rests on.

## The results

| Result | Meaning |
|---|---|
| Passed | Every check passed or does not apply |
| Warning | All mandatory checks passed, and something else needs a look |
| Unable to verify | The Hub does not know enough for at least one mandatory check |
| Failed | At least one mandatory check failed |

The ticket is only as good as its weakest rule:

- One failed rule, or an open point in the ticket itself: **Validation Failed**.
- No failed rule, but one that cannot be verified: **Pending Validation**.
- All rules passed, some perhaps with a warning: **Validation Passed**.

**What is missing never counts as passed.** No standard, no network data, no path or old data all lead to "Unable to verify".

## The checks

Mandatory: valid entries, known source, known destination, address of a name, pair of environments, port, width of the access,
complete path, inspection by a firewall, SSL bypass, justification, duration.

Not mandatory: way back, address translation, NSG or security group of both sides, existing firewall rules, duplicates.

The width of the access uses the same checks as Rule Analysis, with the same settings. A critical one fails, the others warn.

## Set the standards

Administration > Network standards. Only a platform administrator can change them, after a fresh MFA check.

1. Set each pair of environments: allowed, review or blocked.
2. Set ports that are blocked or need a closer look, and what applies to all others.
3. Set the rest. What stays "Not set" gives "Unable to verify".
4. Say why, and save.

Each save is a new version. The old ones stay, and no account of the application can change them. Each report names its version.

**Fill with an example** writes values into the form for a first look. They are not your standards, and nothing is saved by it.

## When it runs again

- The ticket, the standards or the network map changed
- A synchronisation found other firewall rules, interfaces or routes
- The last result is a day old, because dates pass and data gets old
- Somebody chooses **Validate again** on the ticket

Tickets that are past the validation are not touched.

## Names

Looking up names is off by default. Switched on, the worker asks its own name server. The result can differ from what the source
system sees, and it can change later. A wildcard has no address and stays "Unable to verify".

## Limited access

People who are limited to some device groups see the reports of their own tickets. Names, zones and rules of other firewalls are
left out, and the report says so. The result of each check stays visible.
