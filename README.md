# rowsignin

rowsignin is a sign-in server for one app. It keeps your users in your own Postgres, and gives your app short-lived signed tokens that any service can check.

**Status: alpha.** Anything may change between versions. Sign-in with providers was tested with a local OpenID Connect provider only, not with real Google, GitHub, Microsoft, GitLab or Discord accounts.

The project is provided as is. There is no promised support, response time or roadmap.

## What you get

- Email and password, a code or link by email, and sign-in with Google, GitHub, Microsoft, GitLab, Discord or any OpenID Connect provider.
- A second factor from an authenticator app, with recovery codes, asked for on every way in.
- Password reset, and sign-out from one device, the others or all.
- Ready sign-in pages, or an HTTP API and a [TypeScript client](client/README.md) for your own.
- ES256 access tokens with a public key set, signed with keys that change on their own.
- User management with a secret key.
- One stateless container. Everything it keeps is in the `auth` schema of your database.

## Quickstart

You need Docker, and `curl` and `jq` for the calls.

1. Get the code, make the local secrets, and start the server with a Postgres, a local mailbox and an example app.

   ```sh
   git clone https://github.com/anbturki/rowsignin.git && cd rowsignin
   sh scripts/setup.sh
   docker compose up -d --build --wait
   ```

2. Open the example app at <http://localhost:3843> and choose "Sign in", then "Create account". The email arrives in the local mailbox at <http://localhost:3842>.

3. Or do the same with calls. Create an account:

   ```sh
   api=http://127.0.0.1:3840/auth/v1
   flow=$(curl -s $api/sign-up -H 'content-type: application/json' \
     -d '{"email":"alice@example.com","password":"a quiet harbour at dawn"}' | jq -r .flow)
   ```

   Read the code from the mailbox, and trade it for tokens:

   ```sh
   sleep 2
   mail=http://127.0.0.1:3842/api/v1
   code=$(curl -s "$mail/message/latest" | jq -r .Text | sed -n 's/^Code: \([0-9]*\).*/\1/p')
   curl -s $api/sign-in/code -H 'content-type: application/json' \
     -d "{\"flow\":\"$flow\",\"code\":\"$code\"}" | tee session.json | jq .user
   ```

4. Call the server as Alice, and see the keys that check her token.

   ```sh
   curl -s $api/user -H "authorization: Bearer $(jq -r .access_token session.json)" | jq .email
   curl -s $api/jwks.json | jq '.keys[].kid'
   ```

`docker compose down --volumes` removes everything the quickstart made.

## Use it on your database

The server is the image `ghcr.io/anbturki/rowsignin:next`, for amd64 and arm64.

1. Make a login for it, as an administrator. It is tested on PostgreSQL 18.

   ```sql
   create role signin login password '...';
   create schema auth authorization signin;
   ```

   The server creates and updates its tables there when it starts. A database whose `auth` schema already belongs to something else, such as Supabase's, needs a different database.

2. Set the [required settings](docs/configuration.md#required), and put a proxy with TLS in front.

3. Behind a proxy, set [`AUTH_TRUSTED_PROXIES`](docs/configuration.md#proxies). Without it, every caller counts as the proxy, and they share one rate limit.

Your tables can refer to users. Give your own role what it needs, and no more:

```sql
grant usage on schema auth to app_owner;
grant select (id, email, name), references (id) on auth.users to app_owner;

create table notes (
  id uuid primary key default uuidv7(),
  user_id uuid not null references auth.users (id) on delete cascade,
  body text not null
);
```

## Check a token in your own service

Any library that reads a key set can check a token. In TypeScript, with [jose](https://github.com/panva/jose):

```ts
import { createRemoteJWKSet, jwtVerify } from "jose";

const issuer = "https://auth.example.com/auth/v1";
const keys = createRemoteJWKSet(new URL(`${issuer}/jwks.json`));

const { payload } = await jwtVerify(token, keys, {
  issuer,
  audience: "authenticated",
  algorithms: ["ES256"],
});
console.log(payload.sub);
```

A token carries `iss`, `sub` (the user's id), `aud`, `exp`, `session_id`, `role` (always `authenticated`), `email`, `app_metadata`, `aal` (`aal2` after a second factor) and `amr` (how the person signed in).

Policies written for `request.jwt.claims`, the name PostgREST uses, can read the same claims.

## API

[docs/http.md](docs/http.md) has every call. [docs/configuration.md](docs/configuration.md) has every setting, the providers' callback addresses, and how to change a key.

## Limits

- **One app per server.** There are no organizations, tenants or shared sign-in between apps.
- **An access token works until it ends,** 10 minutes by default, even after sign-out. The server's own calls check the session each time; your services check only the token.
- **After 100 passwords tried in an hour, right or wrong, password sign-in for that account is refused** until the hour is over, whoever tried them. The person can still sign in with an emailed code.
- **Whoever can write to the `auth` schema controls every account.** Give no other login more than the grants above.
- **An emailed link finishes in the browser that asked for it.** Opened on another device it cannot sign the app in: the code in the same email works there.
- **An email that could not be sent is only logged.** The caller is not told, since the answer would show who has an account.
- **Not included yet:** Apple and Facebook, passkeys, codes by SMS, changing one's own email address, deleting one's own account, a check against leaked passwords, and a captcha.

## When to use something else

- **Your app is written in TypeScript and has one backend.** Use [Better Auth](https://github.com/better-auth/better-auth) as a library: more sign-in methods, and no extra service. This server uses it for sign-in with providers.
- **You use Supabase, or want SMS, passkeys, SAML or more providers.** Use [Supabase Auth](https://github.com/supabase/auth). It also runs alone and keeps users in Postgres.
- **You need organizations, single sign-on across apps, or to be an OpenID Connect provider yourself.** Use [Keycloak](https://github.com/keycloak/keycloak), [ZITADEL](https://github.com/zitadel/zitadel) or [Logto](https://github.com/logto-io/logto).
- **You want sign-in without any pages of its own, built for large installations.** Use [Ory Kratos](https://github.com/ory/kratos).
- **You need something proven in production today.** This is an alpha.

## Development

You need [Bun](https://bun.sh) and Docker.

```sh
bun install
bun run typecheck
bun run lint
bun run test     # starts and removes its own Postgres and mailbox, on ports 3844 to 3849
bun run build    # builds the client into client/dist
```

The first migration comes from the Better Auth command line, never by hand. With an empty database that has an `auth` schema:

```sh
cd server
SCHEMA_DATABASE_URL=postgres://... bun run schema:generate migrations/0002_change.sql
```

## License

[Apache-2.0](LICENSE). The bundled lists of common passwords and throwaway email domains are under the MIT licence: see [NOTICE](NOTICE).
