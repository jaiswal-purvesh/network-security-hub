# ServiceNow tickets

The Hub reads requested items (RITMs) from ServiceNow, keeps them up to date, and can add internal work notes.
**It never changes a ticket's state, closes it or fulfils it.** The connector has no code for that.

> Until a real ServiceNow is connected, all tickets come from the simulator and carry the label "Simulated".
> The connector follows the documented Table API. It has not been used with a real instance yet.

## What works now

| Task | Who | Where |
| --- | --- | --- |
| Add tickets by number, up to 500 at a time | Firewall Engineer | ServiceNow RITMs > Add tickets |
| Take the numbers from an Excel or CSV file, up to 2 MB | Firewall Engineer | same place |
| Search, filter, see what is missing or unclear | everyone | ServiceNow RITMs |
| Read one ticket again, put it on hold, continue | Firewall Engineer | the ticket |
| Write a work note | Firewall Engineer, Change Approver, Security Analyst | the ticket |
| Set where each field is found | Platform Admin, with a fresh MFA check | Administration > ServiceNow fields |

Validation, path discovery, approvals, POA, batches and deployment of tickets are **not built yet**. The status filter already
lists all 18 statuses. Only Imported, Details Retrieved and On Hold can occur today.

## Two statuses

- **In the Hub:** how far the work here is. Nothing in ServiceNow moves it.
- **In ServiceNow:** what the ticket says there. The Hub shows it and never writes it.

## Connect a real ServiceNow

1. In ServiceNow, create an account for the Hub. It needs to read `sc_req_item`, the request it belongs to, the requester's
   name and email, and the answers of the order form (`sc_item_option`, `sc_item_option_mtom`, `question_answer`).
   Give it nothing else. Ask your ServiceNow administrator which role covers this in your instance.
2. Choose how the Hub signs in.
   - **OAuth client credentials (recommended).** The system property `glide.oauth.inbound.client.credential.grant_type.enabled`
     must be `true`, and the OAuth client needs an application user: the account from step 1.
   - **User name and password.** Works everywhere, but the password has to be renewed by hand.
3. Put the client secret or the password in Azure Key Vault.
4. In the Hub: Administration > Integrations > Add integration, type ServiceNow. Give the address, the vault, the secret name
   and the client ID or user name. Choose **Test connection**.
   "Signed in, but this account sees no requested items" means that a role is missing.
5. Administration > ServiceNow fields: enter where each detail is found. An answer from the order form is `variables.` and the name
   of the question. The name is the technical one, not the text people see.
6. Add one ticket you know and compare every field with ServiceNow. Then add more.
7. For work notes, add the credential for work notes to the integration. The account also needs to write `work_notes`
   on `sc_req_item`. It may be the same account.
8. Remove or disable the simulated ServiceNow, so that nobody has to choose between two.

The worker needs a way out to `https://<your instance>.service-now.com`, port 443. The Hub needs no way in.

## How tickets stay up to date

- New numbers are read at once, in groups of 50.
- Every ticket that is not finished is read again at the interval of the integration, one hour by default.
- A change in ServiceNow is written to the ticket's history with the value before and after.
- If ServiceNow is slow or busy, the Hub tries again every minute, five times, and then at the next interval.
- If ServiceNow refuses the account, the Hub does not try again on its own, because that could lock the account.
- If a ticket disappears, its last details stay, with a warning.

## Nothing is guessed

- A needed field that is empty is listed as missing.
- An environment or a date the Hub does not understand is shown with its original text.
- A field that ServiceNow does not return, for example because of missing rights, is reported as "did not return".
- "As ServiceNow shows it" on the ticket holds the original answers.

## Work notes

A note carries the author's name and a reference such as `NSH-1a2b3c4d5e6f`. If the answer of ServiceNow gets lost, the Hub looks
for that reference before it sends the note again, so no note appears twice. If the account cannot read work notes, the Hub
says "Not confirmed" and leaves it to a person.

## Access by device group

A ticket belongs to no device group until its path is known. With the limit switched on, people who are limited see only
the tickets they added or requested themselves.

## Try the difficult cases (development only)

```sh
docker compose exec worker python -c "import httpx; print(httpx.post('http://panos-sim:8080/servicenow/_fault', json={'fault': 'busy'}).text)"
```

Faults: `auth`, `busy`, `html`, `lost`, `notes`, `fields`, and `none` to end it. `simulators/panos/snow_sim.py` explains them.
