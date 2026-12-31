# 8. A fresh MFA check is tied to the permission

**Decision.** The permissions in `FRESH_MFA` need a multi-factor check from the last 15 minutes for every request that changes
something. `require()` enforces it, so a new route with one of these permissions is protected from the start.

**Why an authentication context.** Entra's v2.0 ID token does not list the methods that were used. An authentication context is
the way for an application to ask for a Conditional Access policy at one moment. The Hub checks the context, `auth_time`, and
that it is the same person and the same session.

**Consequence.** Without the setup in `docs/entra-setup.md`, step 7, sensitive actions are refused. That is on purpose.
