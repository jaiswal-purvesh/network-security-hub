# Enterprise Network Security Hub

Phase 1: the application foundation. Sign-in, roles, audit log, integrations register, background jobs,
notifications, search and the application shell all work. **Nothing connects to a firewall or a cloud yet.** Modules that are not
built say "Coming soon" and show no sample data.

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
| Farid Engineer | Integrations and jobs, read-only |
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

## What is inside

```text
browser > nginx :18080 > web (Next.js)
                      > api (FastAPI) > postgres
                                      > redis > worker (Celery)
idp :19000 is the development identity provider with the test users
```

| Folder | Contents |
| --- | --- |
| `backend/app/core` | Settings, database, errors, logging, OpenID Connect, pagination |
| `backend/app/modules` | One folder per module: identity, audit, integrations, jobs, notifications, settings, search, dashboard, system |
| `backend/migrations` | Alembic migrations, including the audit trigger and database rights |
| `frontend/app`, `components`, `lib` | Pages, reusable components, API client and navigation |
| `simulators/oidc` | Development identity provider |
| `deploy` | NGINX, database roles, company certificates |
| `e2e` | Browser walk-through |
| `docs` | Entra setup and design decisions |

## Security basics

- The session is an opaque `HttpOnly` cookie. The database stores only its hash. It ends after 30 minutes idle or 10 hours.
- Every route names its permission. A test calls every route as every role, and fails if a route has none.
- Nobody can change their own roles, and the last administrator cannot be removed.
- The audit log is append-only and hash-chained. The API's database account cannot change it, or change what a role allows.
- Integrations store where a secret is kept in Azure Key Vault, never the secret. **The Hub does not read the vault yet**; that comes with the first connector in Phase 3.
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
| `NSH_OIDC_*`, `NSH_ENTRA_TENANT_ID` | | See docs/entra-setup.md |

## Not in this phase

Break-glass sign-in, roles limited to a device group, `Idempotency-Key`, data export, reading Key Vault, sending
the audit log to a SIEM, and the production deployment for RHEL.
