# Enterprise Network Security Hub

**Built so far:** firewall inventory, rules and objects for Palo Alto, rule analysis with findings, and change management:
requests, approvals, deployment through Panorama, verification and rollback. ServiceNow tickets (RITMs) can be brought in,
and each of their network rules is validated, with its network path. Their approval follows. Modules that are not built say "Coming soon".

**The firewalls you see are dummy data.** They come from the simulator in `simulators/panos` and are labelled
"Simulated" on every screen and in every export. The connector for a real Panorama or firewall is built, but has never been
used with one. Changes to real systems are switched off.

## Start it

You need Docker with Compose 2.17 or later, 4 GB of free memory, and ports 18080 and 19000.

```sh
docker compose up --build
```

Open <http://localhost:18080>, choose **Sign in with a test user**, and pick one:

| User | Sees |
| --- | --- |
| Asha Platform | Everything in Administration |
| Anita Auditor | Audit log, users, jobs and integrations, read-only |
| Farid Engineer | Firewalls with CSV download, can start a synchronisation |
| Vera Viewer | No administration at all |
| Nadia No-Role | Is refused, which is correct |

Useful addresses: API reference <http://localhost:18080/api/v1/docs>, health <http://localhost:18080/health/ready>.

```sh
docker compose logs -f api worker   # logs, one JSON object per line
docker compose watch                # rebuild when you change code
docker compose down                 # stop, keep the data
docker compose down -v              # stop and delete the data
```

**Builds fail with a certificate error?** Your network inspects TLS. See [deploy/certs/README.md](deploy/certs/README.md).

**Port already in use?** Copy `.env.example` to `.env` and change `HUB_PORT` or `IDP_PORT`.

**Use real Entra ID accounts:** [docs/entra-setup.md](docs/entra-setup.md).

**Limit who sees which firewalls:** [docs/access-by-device-group.md](docs/access-by-device-group.md).

**Request, approve and deploy a change:** [docs/change-management.md](docs/change-management.md).

**Bring in ServiceNow tickets:** [docs/servicenow.md](docs/servicenow.md).

**Validate their network rules:** [docs/validation.md](docs/validation.md) and [docs/network-map.md](docs/network-map.md).

**Prepare for the day Entra ID is down:** [docs/emergency-sign-in.md](docs/emergency-sign-in.md).

## Connect a real Panorama or firewall

1. On Panorama, create an admin with a custom role that allows only **XML API > Operational Requests**, and generate
   an API key for it. Set an API key lifetime.
2. Store the key as a secret in Azure Key Vault. Create an Entra app registration that may read secrets there.
3. Put `NSH_VAULT_TENANT_ID`, `NSH_VAULT_CLIENT_ID` and `NSH_VAULT_CLIENT_SECRET` in `.env`, and run `docker compose up -d worker`.
4. In the Hub: Administration > Integrations > Add integration. Give the address, the vault and the secret name. If Panorama
   uses your own certificate authority, paste its public certificate.
5. Choose **Test connection**, then **Synchronise now**.

It stays "Unverified" until its results have been compared with the vendor console. To switch the dummy
data off, set `NSH_SIMULATOR_URL=` (empty) in `.env` and remove the three simulated integrations.

## What is inside

```text
browser > nginx :18080 > web (Next.js)
                      > api (FastAPI) > postgres
                                      > redis > worker (Celery)
                                        worker > panos-sim (dummy Panorama and firewall)
idp :19000 is the development identity provider with the test users
```

| Folder | Contents |
| --- | --- |
| `backend/app/core` | Settings, database, errors, logging, OpenID Connect, pagination |
| `backend/app/modules` | One folder per module: identity, audit, integrations, firewalls, policies, assessment, changes, tickets, jobs, notifications, settings, search, dashboard, system |
| `backend/connectors` | Connectors. They know nothing about the database or the web |
| `backend/migrations` | Alembic migrations, including the audit trigger and database rights |
| `frontend/app`, `components`, `lib` | Pages, reusable components, API client and navigation |
| `simulators` | Development identity provider and the PAN-OS simulator |
| `deploy` | NGINX, database roles, company certificates |
| `e2e` | Browser walk-through |
| `docs` | Entra setup, Firewall Management and design decisions |

## Security basics

- The session is an opaque `HttpOnly` cookie. The database stores only its hash. It ends after 30 minutes idle or 10 hours.
- Every route names its permission. A test calls every route as every role, and fails if a route has none.
- Nobody can change their own roles, and the last administrator cannot be removed.
- The audit log is append-only and hash-chained. The API's database account cannot change it, or change what a role allows.
- Integrations store where a secret is kept in Azure Key Vault, never the secret. Only the worker may read the vault.
- The PAN-OS client can only read: `show` commands and `type=config&action=show`. It has no code for anything else.
- A simulated integration can never be pointed at a real system, and production refuses the simulator.
- `NSH_ENVIRONMENT=production` refuses to start without HTTPS, Entra ID, a role map and a real session secret.

`compose.yml` is for local development only: it has known passwords and an identity provider that lets anyone in.
The production files for RHEL are not part of this delivery.

## Work on the code

Backend, with Python 3.13 and the test database roles (see `.github/workflows/ci.yml`):

```sh
cd backend && python -m venv .venv && . .venv/bin/activate
pip install -r requirements.lock -e '.[dev]'
pytest && ruff check . && mypy app && lint-imports
alembic revision --autogenerate -m "what changed"    # then review it and add GRANTs for new tables
```

Frontend, with Node 22 or later:

```sh
cd frontend && npm ci
npm test && npm run lint && npm run typecheck
```

After changing the API: `python -m app.cli openapi > ../frontend/openapi.json`, then `npm run gen:api`.

## Settings

All backend settings start with `NSH_` and are defined, with their limits, in `backend/app/core/config.py`. Any of
them can also be a file in `/run/secrets` with the same name in lower case, such as `/run/secrets/nsh_session_secret`.

| Setting | Default | Meaning |
| --- | --- | --- |
| `NSH_PUBLIC_BASE_URL` | `http://localhost:18080` | The address in the browser |
| `NSH_DATABASE_URL` | required | Application account |
| `NSH_MIGRATION_DATABASE_URL` | none | Owner account, for migrations only |
| `NSH_REDIS_URL` | `redis://localhost:6379/0` | Job queue |
| `NSH_SESSION_SECRET` | required | At least 32 characters |
| `NSH_SESSION_IDLE_MINUTES` | 30 | 5 to 480 |
| `NSH_SESSION_ABSOLUTE_HOURS` | 10 | 1 to 24 |
| `NSH_VAULT_TENANT_ID`, `_CLIENT_ID`, `_CLIENT_SECRET` | none | Identity that reads Key Vault. Worker only |
| `NSH_SIMULATOR_URL` | none | Address of the simulator. Refused in production |
| `NSH_OIDC_*`, `NSH_ENTRA_TENANT_ID` | | See docs/entra-setup.md |
| `NSH_MFA_AUTH_CONTEXT` | `c1` | Entra authentication context for sensitive actions. See docs/entra-setup.md, step 7 |
| `NSH_EMERGENCY_SIGN_IN`, `NSH_EMERGENCY_KEY` | off | See docs/emergency-sign-in.md |
| `NSH_CHANGES_LIVE_WRITES`, `NSH_EXECUTOR_VAULT_*` | off | Changes on a real Panorama. See docs/change-management.md |

## Not built yet

`Idempotency-Key`, sending the audit log to a SIEM, FortiGate, Azure Firewall and Strata Cloud Manager, and the production deployment for RHEL.
Network data directly from Azure and AWS (an Excel file works today), and the approval, POA and deployment of ServiceNow tickets.
