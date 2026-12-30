# 2. Two tables beyond the requested ten

**Decision.** Phase 1 creates the ten requested tables plus `role_permissions` and `user_sessions`.

**Why.** `role_permissions` links roles to permissions, which RBAC needs. `user_sessions` keeps sessions on the
server, so signing out, disabling a user or "sign out everywhere" takes effect at once. A signed token in the
browser would stay valid until it expired.
