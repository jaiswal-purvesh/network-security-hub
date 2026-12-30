# 3. A local identity provider instead of a password login

**Decision.** There is no local username and password. For development, `simulators/oidc` provides test users
through real OpenID Connect.

**Why.** A bypass such as `AUTH_DISABLED=true` leaves the real sign-in code untested and is one mistake away
from production. Here the same code runs in both cases. With `NSH_ENVIRONMENT=production` the Hub refuses to
start unless the provider is Entra ID.

**Open.** The break-glass account from the architecture is not built. Until it is, an Entra outage means that
nobody can start a new session. It belongs to Phase 2.
