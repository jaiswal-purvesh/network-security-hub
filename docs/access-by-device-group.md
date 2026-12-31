# Access by device group

Roles decide what people can do. Access rules decide which firewalls they see. Each rule links one Entra group to
device groups, with everything below them. It is off after an upgrade, so nobody loses access by surprise.

## Set it up

**Administration > Access by device group**, as a platform administrator:

1. Add a rule for each team: a name, the object ID of its Entra group, and its device groups.
2. For teams that need everything, such as auditors, choose **All firewalls**.
3. Read the list of people who would see nothing. Then switch the limit on.

The group must also be assigned to the application in Entra (`entra-setup.md`, step 5). The Hub learns about a new
group member at that person's next sign-in. A changed rule works at once, for people who are signed in too.

## What a limited user sees

| Data | Limit |
|---|---|
| Firewalls, health | Those in the user's device groups |
| Rules, history, hit counts | Rules that reach one of these firewalls, so also rules of the groups above |
| Findings | Findings of these rules |
| Objects, templates | Those of the same groups and the groups above |
| Integrations, jobs | Systems that hold one of the device groups |
| Policy copies | None: a copy holds the whole policy of a system |
| Audit log | Not limited. It is one record for the platform. Give `audit:view` only to people who oversee all of it |

- Rules of a group above are read only: a limited user cannot edit their details or work on their findings.
- Someone in several groups sees all of their device groups. Someone without a rule sees no firewalls.
- Platform administrators always see everything.
- Firewalls added by hand, and firewalls in no device group, are seen only by people with all firewalls.
- The history of findings on the overview is hidden, because it was counted over all firewalls.

## How it works

The limit is attached to the database session of each request and added to every query, so a new screen or export is
limited without extra code (`app/modules/access/visibility.py`). A test calls every read route as a limited user and
fails if a hidden firewall, address or rule name appears in any answer.
