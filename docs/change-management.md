# Change management

A firewall change starts as a request and ends as a rule that was read back from the firewalls. In between: automated
validation, approval stages, a preview from the live configuration, and a release by a second person.

## Set it up

As a platform administrator, **Administration > Change approvals**:

1. Add each application with its owner. The owner needs any role in the Hub and one sign-in.
2. For the stages Information Security, Network team and Change management, enter the Entra group that decides. Its members
   also need the role Change Approver. Without a group, every change approver can decide.
3. Optional: an escalation group for each stage, and the time to decide.

**Administration > Settings** holds the security profile group and log forwarding profile for new rules, and how long an
approval stays valid after the planned date.

## The way of a request

| Step | Who | What the Hub checks |
|---|---|---|
| Submit | Requester | Addresses, networks, ports, protocol, zones, existing and conflicting rules, other requests, breadth of the access |
| Approve | Application owner, Information Security, Network team, Change management | Not the requester, one person for one stage, in this order. The last stage needs the ServiceNow number |
| Prepare | Firewall engineer | Makes a preview from the live configuration. Nothing is written |
| Release | A second person: engineer or change approver | Not the requester, not who prepared it, not before the planned time |
| Deploy | The executor, without a person | Everything above again, then the steps below |

An edited request loses all approvals. A rejected one can be edited and submitted again.

**Emergency change.** Information Security and Network team decide before the deployment. The other stages review it within
two days. If one of them rejects it, the change stays on the firewalls, and the engineers are told to decide about a rollback.

**ServiceNow.** The Hub has no connection to it. The number is typed in, and the last approver checks it in ServiceNow.

## What the executor does

1. Checks the approvals against the exact content of the request.
2. Locks Panorama, and stops if anyone has uncommitted work.
3. Reads the live configuration, builds the plan again, and stops if it is not the released preview.
4. Saves a snapshot, writes the steps, reads them back, and asks Panorama to validate.
5. Commits only its own changes, and pushes the one device group.
6. Reads everything again: the rule and its place on Panorama, the push result, the policy status and the rule list of each
   firewall. Only if all of it is right does the change become **Deployed and verified**.

| Result | Meaning |
|---|---|
| Deployed and verified | Proven on Panorama and on every firewall |
| Failed, nothing changed | It stopped before the commit, or Panorama refused the commit. The Hub checked that nothing changed |
| Needs attention | Something was written, and the result is missing or not proven on at least one firewall |

After **Needs attention**: read the log, then check the result again, push again, or roll back. The Hub never repeats a
write by itself.

**A push delivers everything that is committed on Panorama for the device group and not yet pushed**, also the work of
others. Look at the policy status of the group before you release.

## Rollback

The Hub undoes one change with the opposite steps, and never loads a whole configuration. An added rule is removed. A
changed rule gets its old values. A removed rule comes back in its old place. If somebody has edited the rule since, or its
neighbours are gone, the Hub stops and says what to do by hand. A rollback needs a reason, a preview and a second person.

## First change on a real Panorama

Writing was built from Palo Alto's documentation and tried on the simulator only. It is off until you switch it on.

1. On Panorama, make a separate administrator for the Hub, for example `hub-changes`, with a custom admin role: XML API
   Configuration, Operational Requests and Commit; device group policies and objects; no "Commit for other admins".
2. Store its API key in a vault of its own. Give a new Entra identity the right to read this one secret. The worker's
   identity must not have it.
3. In `.env`, set the three `NSH_EXECUTOR_VAULT_` values. In the integration, fill in **Credential for approved changes**.
4. Use a test device group with one firewall that carries no traffic. Set `NSH_CHANGES_LIVE_WRITES=true`, then run
   `docker compose up -d worker executor`.
5. Deploy and roll back one change of each type. Compare each step with Panorama. Two parts of the API are not fully
   documented and need a close look: taking the configuration and commit locks, and the result of a push for each firewall.
   If the Hub cannot read them, it reports a failure, not a success.
6. Switch it off again if anything differs, and send the deployment log to the developers.

## Limits

- Panorama device groups only. No NAT rules, no shared rules, no standalone firewalls, no Strata Cloud Manager.
- New rules allow traffic and go into the pre-rules of the device group.
- An expiry date is a reminder and a finding. It does not remove the rule.
