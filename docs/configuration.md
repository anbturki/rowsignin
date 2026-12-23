# Configuration

Everything is an environment variable, read once at start. A missing or wrong value stops the server and names the variable. An empty value counts as not set.

Any variable can come from a file instead: set `<NAME>_FILE` to its path.

## Required

| Variable              | What it is                                                                                                                                                                               |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AUTH_PUBLIC_URL`     | Where people and apps reach the server, such as `https://auth.example.com`. It must be `https`, except on this machine                                                                   |
| `AUTH_DATABASE_URL`   | A Postgres database. The login owns the `auth` schema, or may create it. It connects directly or through a pooler that passes on `options`, since the server fixes its own `search_path` |
| `AUTH_ENCRYPTION_KEY` | At least 32 random characters. Seals signing keys and authenticator secrets in the database                                                                                              |
| `AUTH_SMTP_URL`       | Your mail server, such as `smtps://user:password@smtp.example.com:465`                                                                                                                   |
| `AUTH_EMAIL_FROM`     | The sender, such as `My app <auth@example.com>`                                                                                                                                          |

`openssl rand -hex 32` makes a good key.

## Your app

| Variable                       | Default    | What it is                                                                                                 |
| ------------------------------ | ---------- | ---------------------------------------------------------------------------------------------------------- |
| `AUTH_APP_NAME`                | `Your app` | Shown on pages, in emails and in authenticator apps                                                        |
| `AUTH_REDIRECT_URLS`           | none       | Comma-separated addresses people may be sent back to. Each must match exactly, with its path and any query |
| `AUTH_ALLOWED_ORIGINS`         | none       | More origins whose pages may call the API. Origins of the redirect list already may                        |
| `AUTH_SECRET_KEY`              | none       | Turns on the [admin API](http.md#manage-users). At least 32 characters. Keep it on your servers            |
| `AUTH_SIGN_UP`                 | `open`     | `closed` lets in only the users you add                                                                    |
| `AUTH_PASSWORD_MIN_LENGTH`     | `10`       | 8 to 64. The 100,000 most common passwords are always refused                                              |
| `AUTH_BLOCK_DISPOSABLE_EMAILS` | `false`    | Refuses new accounts on known throwaway domains                                                            |

## Tokens and sessions

| Variable                    | Default                           | What it is                             |
| --------------------------- | --------------------------------- | -------------------------------------- |
| `AUTH_JWT_ISSUER`           | `AUTH_PUBLIC_URL` with `/auth/v1` | The `iss` claim                        |
| `AUTH_JWT_AUDIENCE`         | `authenticated`                   | The `aud` claim                        |
| `AUTH_ACCESS_TOKEN_SECONDS` | `600`                             | 60 to 3600                             |
| `AUTH_SESSION_IDLE_DAYS`    | `14`                              | A session unused for this long ends    |
| `AUTH_SESSION_MAX_DAYS`     | `90`                              | Every session ends after this          |
| `AUTH_KEY_ROTATION_DAYS`    | `90`                              | How often a new signing key takes over |

## Email

| Variable                    | Default | What it is                                                                                                                                                                                                                                 |
| --------------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `AUTH_SMTP_ALLOW_PLAINTEXT` | `false` | Comma-separated hosts that may get email without TLS, such as `mail`. Only for a mail server on your own private network. The server does not start when `AUTH_SMTP_URL` is `smtp` and its host is not on the list. `true` allows any host |

## Providers

A provider is on when both of its values are set: `AUTH_<PROVIDER>_CLIENT_ID` and `AUTH_<PROVIDER>_CLIENT_SECRET`. Register this callback address with it:

```
https://auth.example.com/auth/v1/callback/<provider>
```

| Provider                    | `<PROVIDER>` | Also                                                                                                                                                                                                                                                  |
| --------------------------- | ------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Google                      | `GOOGLE`     |                                                                                                                                                                                                                                                       |
| GitHub                      | `GITHUB`     | A GitHub App needs the "Email addresses" account permission                                                                                                                                                                                           |
| Microsoft                   | `MICROSOFT`  | `AUTH_MICROSOFT_TENANT_ID`, default `common`. Add the optional claims `email`, `verified_primary_email` and `verified_secondary_email` to the app's ID token, or its people are refused: Microsoft does not say otherwise that an address is verified |
| GitLab                      | `GITLAB`     | `AUTH_GITLAB_ISSUER` for your own GitLab. It must confirm email addresses: turn that on there, then set `AUTH_GITLAB_CONFIRMS_EMAILS=true`. Accounts made there while it was off count as confirmed, so check those first                             |
| Discord                     | `DISCORD`    |                                                                                                                                                                                                                                                       |
| Any OpenID Connect provider | `OIDC`       | `AUTH_OIDC_ISSUER`, and `AUTH_OIDC_NAME` for its button, default `Single sign-on`                                                                                                                                                                     |

A provider signs in only people whose email address it has verified. When that address already has an account, both lead to the same one, and its owner gets an email.

Requests to providers never go to a private address. For a provider inside your network, set `AUTH_OIDC_ALLOW_PRIVATE=true`: it allows the origin of `AUTH_OIDC_ISSUER` and nothing else. That one may also be `http`.

## Proxies

| Variable               | Default | What it is                                                                                                                                                                                       |
| ---------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `AUTH_TRUSTED_PROXIES` | none    | Comma-separated addresses, ranges or host names of your own proxies, such as `10.0.0.0/8` or `gateway`. A name is looked up again every 30 seconds, and logged when it stops or starts resolving |

The caller's address decides rate limits. The server believes `X-Forwarded-For` only from these proxies, and reads it from the right, past every proxy on the list.

Limits are counted in the database, so all copies of the server share them:

| What                                                      | Limit                         |
| --------------------------------------------------------- | ----------------------------- |
| Requests from one address                                 | 300 in 10 minutes             |
| Wrong or right passwords for one account from one address | 10 in 15 minutes              |
| Passwords tried for one account from anywhere             | 100 in an hour                |
| Emails one address may cause to one person                | 6 in an hour                  |
| Emails to one person from anywhere                        | 30 in an hour                 |
| Emails caused by one address                              | 30 in an hour                 |
| Tries at one emailed code                                 | 5                             |
| Wrong secret keys from one address                        | 20 in 10 minutes              |
| Wrong second factors for one person                       | 10, then a wait of 15 minutes |

An IPv6 caller counts by its /64 network, and all of a /48 together by ten times the limit, or twice for emails to one person.

## Server

| Variable                  | Default | What it is                                                     |
| ------------------------- | ------- | -------------------------------------------------------------- |
| `AUTH_PORT`               | `3840`  | The port it listens on                                         |
| `AUTH_DATABASE_POOL_SIZE` | `10`    | Database connections per server                                |
| `AUTH_LOG_LEVEL`          | `info`  | `trace`, `debug`, `info`, `warn`, `error`, `fatal` or `silent` |

`GET /healthz` answers while the process runs, and `GET /readyz` while the database answers too.

The log is JSON on standard output. It never holds a password, code, token or link, nor the query of an address.

## Change a key

**The encryption key.** Set the new one as `AUTH_ENCRYPTION_KEY` and the old one as `AUTH_ENCRYPTION_KEY_PREVIOUS`, and restart every copy of the server. Each seals what it finds again with the new key. Then remove the old one. Codes in emails already sent stop working.

**The secret key.** Change `AUTH_SECRET_KEY` and restart. The old one stops working at once.

**A signing key that leaked.** Change the encryption key, then:

```sh
curl https://auth.example.com/auth/v1/admin/keys/rotate \
  -H "authorization: Bearer $AUTH_SECRET_KEY" \
  -H 'content-type: application/json' -d '{"revoke":true}'
```

Every access token signed before stops working. Apps get a new one with their refresh token. Services that keep the key set for a while accept old tokens until they read it again.
