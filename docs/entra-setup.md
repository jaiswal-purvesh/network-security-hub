# Connect Entra ID

For the Entra administrator:

1. **App registrations > New registration.** Single tenant. Redirect URI, type Web:
   `https://<your-host>/api/v1/auth/callback` (for local tests `http://localhost:18080/api/v1/auth/callback`).
2. **Certificates & secrets.** Create a client secret and note when it expires.
3. **Token configuration > Add groups claim.** Choose **Groups assigned to the application**, as group ID, in the
   ID token. With "all groups", Entra leaves the list out for people in many groups, and the Hub refuses them.
4. **Enterprise applications > this app > Properties.** Set Assignment required to Yes.
5. **Users and groups.** Assign one group per Hub role.
6. **Conditional Access.** Require MFA for this application. The Hub does not check MFA itself.

Hand over: tenant ID, client ID, client secret, and each group's object ID with its role.

For the Hub operator, in `.env` (one line for the map):

```sh
NSH_OIDC_PROVIDER=entra
NSH_ENTRA_TENANT_ID=...
NSH_OIDC_CLIENT_ID=...
NSH_OIDC_CLIENT_SECRET=...
NSH_OIDC_ROLE_MAP={"<group object id>":"platform_admin","<group object id>":"viewer"}
```

Role codes: `platform_admin`, `firewall_engineer`, `change_approver`, `security_analyst`, `auditor`, `viewer`.
Map at least one group to `platform_admin`, or nobody can administer the Hub.

Then `docker compose up -d api worker`. Roles follow the groups at each sign-in.

The API container must reach `login.microsoftonline.com`. If a proxy is needed, add `HTTPS_PROXY` and
`NO_PROXY=postgres,redis,idp` to the api service's environment.
