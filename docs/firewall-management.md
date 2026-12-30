# Firewall Management

What the module does, what it needs from Panorama, and what it deliberately does not do.

## Connect a Panorama

1. On Panorama, create an administrator for the Hub with the dynamic role **Superuser (read-only)**. Palo Alto documents
   that this role gives the XML API in a read-only state. Do not use a custom role with the XML API permission
   "Configuration": that permission also allows changes.
2. Create an API key for this administrator and store it in Azure Key Vault. Set an API key lifetime on Panorama.
3. Open TCP 443 from the Hub server to the active Panorama.
4. In the Hub: Administration, Integrations, Add integration. Enter the address, the vault and secret name, and the
   certificate of your certificate authority if Panorama uses one.
5. Choose Test connection, then Synchronise now.

The key is read by the worker only, sent in a header, and never stored, logged or returned by the API.

## What is read

| Data | Request |
| --- | --- |
| Panorama and HA state | `show system info`, `show high-availability state` |
| Firewalls, device groups | `show devices all`, `show devicegroups`, `show dg-hierarchy` |
| Rules and objects | `type=config&action=show`, for each device group and six shared sections |
| Template stacks, template names | `type=config&action=show`. The contents of templates are not read |
| Hit counts | `show rule-hit-count`, sent to each firewall through Panorama |
| Health | `show session info`, `show system resources` and similar, sent to each firewall through Panorama |

`action=show` reads the active configuration: what is committed on Panorama. Changes that are not committed do not show.
The XML API is used for everything because it covers all supported PAN-OS versions with one format.

The client has no code path for `set`, `edit`, `delete`, `commit` or any other change.

## How it behaves

- **Schedule.** Each integration has its own interval: 15 minutes to 1 day, or only by hand.
- **Failures.** Connection problems are retried three times at once. After that the whole synchronisation is tried again
  after 1, 5 and 15 minutes. A refused key is not retried early, because that could lock the account. Administrators and
  firewall engineers get one notification for each problem.
- **A failed synchronisation changes nothing.** If only the rules cannot be read, the firewalls are still updated, and the
  message says so.
- **Duplicates.** The database refuses a second synchronisation of the same system while one is waiting or running.
  Rules are recognised by UUID, or by name on versions without one.
- **History.** Every change to a rule is recorded with the old and new value. A rule that only moves is not a change.
  Rules that disappear are marked as removed. Settings hold how long history and policy copies are kept.
- **Details kept in the Hub.** Location, environment, owner, notes, rule owner, application name and expiry date are never
  overwritten by a synchronisation and never written to a firewall.

## Searching by address and port

The Hub resolves address objects, groups, ranges, negated rules and same-named objects in different device groups. A NAT
rule is found by its original and its translated destination address. These have no fixed value in the configuration, so an
address or port search cannot see inside them. The rule page names them:

- FQDN objects, dynamic address groups, external dynamic lists, regions and wildcard masks
- services set to `application-default`

An application search matches the names in the rule. It does not look inside application groups or filters.

## Hit counts

Counts are since the counter was last reset on the firewall. For a high-availability pair the higher number is used,
because Palo Alto does not document whether the peers share their counters. If two rules that reach one firewall have the
same name, the count is shown as not known instead of guessed.

## CSV import

Columns: `name`, `vendor`, `management_ip`, `serial`, `model`, `version`, `location`, `environment`, `owner`, `notes`.
Environment is one of production, dr, uat, test, development, lab. A CSV export can be imported again. The file is
checked first, and nothing is imported while a line has an error.

## Not verified yet

The answers follow Palo Alto's documentation, pan-os-python and pango. No real Panorama has been connected. Check these
first when access exists:

1. The rules of one device group and one firewall against the Panorama web interface.
2. That a firewall's hit counts include the rules pushed by Panorama, and how an HA pair counts.
3. The template name request (`/template/entry/@name`), and virtual systems on a firewall with more than one.
4. How long a full synchronisation takes.

Not read: rules created locally on a firewall that Panorama manages, and the default intrazone and interzone rules.
