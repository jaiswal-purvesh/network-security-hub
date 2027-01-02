# 13. A path is calculated from routes, and a gap is never filled

**Decision.** The path comes from routes, interfaces and NAT rules that were read or imported. Each hop names its source. When a
piece is missing or two answers are possible, the search ends with "unknown".

**Why.** A guess that looks like a finding is the most dangerous answer here: somebody would approve access that no firewall sees.

**Decision.** Standards are data with versions, not code. Without a standard its check says "unverified". Mandatory checks are
fixed in code, so that nobody can switch off inspection for one ticket.

**Decision.** A report is a row that is never changed. The same result again only moves its time of confirmation. The database role
of the application may not update anything else.

**Decision.** Live and simulated networks, firewalls and tickets never meet in one calculation.

**Consequence.** At the beginning most rules are "Unable to verify". This shows what the map and the standards still miss.
