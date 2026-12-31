# Emergency sign-in

For the day Entra ID is down. One or two named people sign in with a password and an authenticator app. They get the
Platform Admin role. It is off until someone switches it on, on the server.

## Set it up

1. In `.env`, set a key and switch it on:

   ```sh
   NSH_EMERGENCY_KEY=<output of: openssl rand -hex 32>
   NSH_EMERGENCY_SIGN_IN=true
   ```

2. Create the account. The password and the authenticator secret are shown once.

   ```sh
   docker compose run --rm migrate python -m app.cli emergency-create breakglass-1 "Full Name"
   docker compose up -d api worker
   ```

3. Add the secret to the authenticator app of that person. Seal the password in a safe place, away from the phone.
4. Test it from the sign-in page, and tell the other administrators first: all of them get a critical notification.

Keep `NSH_EMERGENCY_KEY` with the other server secrets. If it changes, every emergency account needs a reset.

## Use it

On the sign-in page, open **Entra ID is down: emergency sign-in**. The session lasts 60 minutes
(`NSH_EMERGENCY_SESSION_MINUTES`). Five wrong attempts lock the account for 15 minutes.

Afterwards: check the audit log for `auth.emergency_sign_in`, then reset the account.

## Manage it

```sh
docker compose run --rm migrate python -m app.cli emergency-reset breakglass-1    # new password and secret
docker compose run --rm migrate python -m app.cli emergency-remove breakglass-1
```

To switch it off, set `NSH_EMERGENCY_SIGN_IN=false` and run `docker compose up -d api worker`. Open emergency sessions
end at once.

## How it is protected

- The web application cannot create an account, change a password or replace an authenticator. The database refuses it.
- The password is stored as an scrypt hash, and the authenticator secret is encrypted with `NSH_EMERGENCY_KEY`.
- A code works once. All failures give the same answer.
- Someone who holds both the server and the database can create an account. The audit log shows it as `emergency.create`.
