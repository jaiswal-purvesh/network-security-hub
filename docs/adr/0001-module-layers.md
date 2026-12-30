# 1. Module layers

**Decision.** Each module has `api.py`, `application.py`, `infrastructure.py` and `domain.py`. Imports go in
that order only: api, application, infrastructure, domain. `lint-imports` enforces it in CI.

**Why.** The architecture package said that `application` may import only `domain`, with interfaces for every
table. For create, read and update work, that adds an interface and a second model per table without
protecting anything. The rule worth keeping is that `domain` depends on nothing, because the risk checks and
plan hashing of later phases live there. Connectors (Phase 3) do get interfaces, because they have several
implementations.

**Consequence.** Files, not folders. A module that outgrows a file turns it into a package with the same name.
