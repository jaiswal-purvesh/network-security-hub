# 7. Access by device group is enforced in the database session

**Decision.** The limit is worked out once per request and attached to the SQLAlchemy session, which adds it to every SELECT
on the limited tables. Routes and queries do not repeat it.

**Why.** Firewalls, rules and findings are read in more than fifty places. One forgotten filter would be a leak, and it would
look like a working page.

**Rejected.** Row-level security in PostgreSQL: it also covers raw SQL, but it needs a session variable on pooled connections,
and rule targets make the policies slow. It can be added later as a second barrier.

**Consequence.** Raw SQL (`text()`) is not limited. Do not use it to read these tables for a user. Background jobs have no
user, so they see everything; code that notifies people asks `access.works_in` first.
