# Rule Analysis

The security assessment of the collected firewall rules. It reads what the Hub has stored and never contacts a firewall.

## How an assessment runs

The worker looks every minute whether something changed: a synchronisation, a rule, a rule's details, a check or its
settings. It then assesses all rules, at most every two minutes, and at least once on each new day because dates pass.
"Assess now" starts one by hand.

One check that fails does not stop the others, and its findings stay as they are.

## The checks

Each check is one function in `backend/app/modules/assessment/checks.py` with its own parameters, default severity and
advice. Severity, parameters and on/off are changed in the Hub under Rule Analysis, Security checks.

| Check | Default severity | Reports |
| --- | --- | --- |
| `any-any` | Critical | Allow rule with any source and any destination |
| `inbound-unrestricted` | Critical | The internet may connect, and destination, application or service is open |
| `public-ssh`, `public-rdp` | Critical | SSH or Remote Desktop from the internet, by application or port |
| `outbound-unrestricted` | High | Any internet destination with any application or any service |
| `unnecessary-service` | High | Telnet, FTP and others from a list you can edit |
| `excessive-permissions` | High | Any application on any service or on very many ports |
| `expired` | High | Still enabled after the expiry date in the Hub |
| `broad-source`, `broad-destination` | Medium | More addresses than a /16 (adjustable) |
| `shadowed` | Medium | One earlier rule already decides all of its traffic |
| `duplicate` | Low | An earlier rule matches the same traffic with the same action |
| `zero-hit` | Low | No hits for 90 days (adjustable), proven on every firewall |
| `no-description`, `no-owner`, `no-justification` | Low | Missing documentation |
| `disabled` | Informational | Disabled rule |

Under Administration, Settings: the zones that face the internet, and the ticket prefixes that count as a justification.
**Check the zone names first.** Exposure checks depend on them.

### Deliberate limits

- Exposure, scope, duplicate and shadow checks look at security rules. NAT rules get the documentation, expiry, disabled
  and zero-hit checks.
- A public website, any source to one server on a fixed port and application, is not reported as unrestricted.
- The duplicate and shadow checks say nothing when they are not sure: FQDN objects, dynamic groups, users, URL categories
  and schedules are compared by name only. A rule that only several earlier rules cover together is not reported.
- Application groups and filters are not opened.
- A schedule on the firewall is not read as an expiry date.

## Zero hits

A counter of zero proves little. The Hub reports "no hits" for a period only when

1. every firewall that receives the rule gave a reading in the last two days,
2. the counter has been counting for the whole period: no reset and no newer rule, and
3. no firewall counted a hit in the period.

Otherwise the usage page says "Cannot tell" and names the reason. An existing finding then stays open: a silent firewall or
a reset counter does not mean that the problem is gone. The evidence also shows whether traffic logging is on and
whether an application is recorded. The advice never is to delete a rule because of the counter alone.

Usage over time comes from the difference between two readings, so it starts when the Hub starts.

## Findings

One problem on one rule is one finding. It keeps its number, dates and history through every assessment.

```text
open -> under review -> remediation requested -> fixed (set by the assessment) -> closed (by a person, with a comment)
   \-> exception requested -> accepted until a date, or refused
```

- Only the assessment can say that a problem is gone, and only a person can close the finding after that.
- A problem that comes back opens the same finding again.
- An exception needs a reason and an end date of at most a year. Someone with the role Change Approver decides, never the
  person who asked. It ends on its date, or when the rule matches other traffic than before.
- History can only be added to. The application's database account has no right to change or delete it. Removing an
  integration removes its firewalls, rules and findings.

| Role | May |
| --- | --- |
| Viewer | Read |
| Auditor | Read, export |
| Firewall Engineer | Assign, comment, change status, close, ask for an exception, export, start an assessment |
| Security Analyst | The same, and change the checks |
| Change Approver | Approve or refuse an exception, export |
| Platform Admin | Read, change the checks |

## Not verified yet

The checks were tested against the simulator. Run them on a real policy, and review the first findings with an engineer
who knows it, before anyone acts on the numbers.
