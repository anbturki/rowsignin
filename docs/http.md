# HTTP API

Paths start with `/auth/v1`. Bodies are JSON, sent with `content-type: application/json`, and at most 32 KB.

A refusal is an [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problem. Decide by its `code`, which stays the same; the [client's list](../client/src/error-codes.ts) has them all.

```json
{
  "type": "about:blank",
  "status": 401,
  "code": "credentials_invalid",
  "detail": "The email address or password is wrong.",
  "request_id": "0b9f..."
}
```

A `429` carries `Retry-After` in seconds.

## Sign in

| Call                     | Body                         | Answer                                                            |
| ------------------------ | ---------------------------- | ----------------------------------------------------------------- |
| `POST /sign-up`          | `email`, `password`, `name`? | `202` with a `flow`, and an email with a code                     |
| `POST /sign-in/password` | `email`, `password`          | Tokens, or a second step                                          |
| `POST /sign-in/email`    | `email`                      | `202` with a `flow`, and an email with a code                     |
| `POST /sign-in/code`     | `flow`, `code`               | Tokens, or a second step. Ends a sign-up too                      |
| `POST /sign-in/mfa`      | `mfa_token`, `code`          | Tokens. The code is from the authenticator app or a recovery code |
| `POST /password/forgot`  | `email`                      | `202` with a `flow`, and an email with a code and a link          |
| `POST /password/reset`   | `flow`, `code`, `password`   | `204`. Every session ends                                         |

Tokens:

```json
{
  "access_token": "eyJ...",
  "token_type": "bearer",
  "expires_in": 600,
  "refresh_token": "...",
  "user": { "id": "...", "email": "alice@example.com", "name": "" }
}
```

A second step:

```json
{
  "mfa_required": true,
  "mfa_token": "...",
  "mfa_methods": ["totp", "recovery_code"]
}
```

An account exists only once its address is confirmed. Sign-up and the emailed calls answer the same whether or not the address has an account, so a `flow` proves nothing. Keep it in the browser that asked, and never read it from an address: with a flow of their own in a link, a stranger could have someone confirm the account they made. If your app keeps it in a cookie or a server session, check `Origin` on your own sign-up form, or another site can plant one there.

`/sign-up`, `/sign-in/email` and `/password/forgot` also take `redirect_to`, `code_challenge` and `state`, as below. A sign-in email then carries a link beside its code, which leads back to your app.

## Sign in with a redirect

For the server's pages and for providers. It is the authorization code flow with PKCE ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)), method S256. The [client](../client/README.md) does all of it.

1. Make a random `code_verifier` of 43 to 128 characters, and a `state`. Keep both in the browser.
2. Send the person to one of these, with `redirect_to`, `code_challenge` and `state` in the query:

   | Address                              | What it shows              |
   | ------------------------------------ | -------------------------- |
   | `/auth/sign-in`                      | The sign-in page           |
   | `/auth/sign-up`                      | The page for a new account |
   | `/auth/v1/authorize?provider=google` | The provider, at once      |

3. They come back to `redirect_to` with `code` and `state`, or with `error` and `state`. Check the `state`.
4. Trade the code. It works once, within 2 minutes:

   ```json
   { "grant_type": "authorization_code", "code": "...", "code_verifier": "..." }
   ```

`redirect_to` must equal an entry of `AUTH_REDIRECT_URLS`, character by character. Anything else is refused and nobody is redirected.

`GET /providers` lists the providers that are set up.

## Sessions

| Call             | Body                                             | What it does                                  |
| ---------------- | ------------------------------------------------ | --------------------------------------------- |
| `POST /token`    | `grant_type` of `refresh_token`, `refresh_token` | New tokens. The old refresh token is used up  |
| `POST /sign-out` | `scope`: `session`, `others` or `all`            | Ends this session, the others, or all of them |

A refresh token works once. A repeat within 10 seconds answers with the same new refresh token, for an answer that got lost. A later repeat means it was copied, and ends the session.

## The signed-in user

With `Authorization: Bearer <access token>`:

| Call                            | Body                           | What it does                                                                                                        |
| ------------------------------- | ------------------------------ | ------------------------------------------------------------------------------------------------------------------- |
| `GET /user`                     |                                | The user                                                                                                            |
| `PATCH /user`                   | `name`?, `user_metadata`?      | Changes their own details                                                                                           |
| `POST /user/password`           | `password`, `current_password` | Changes the password and ends the other sessions. Without a password yet, it needs a sign-in in the last 10 minutes |
| `POST /user/mfa/totp`           |                                | Starts a second factor: a `secret`, and a `uri` to show as a QR code. Needs a sign-in in the last 10 minutes        |
| `POST /user/mfa/totp/confirm`   | `code`                         | Turns it on. Answers 10 `recovery_codes`, shown once, and a new `access_token`                                      |
| `POST /user/mfa/totp/remove`    | `code`                         | Turns it off                                                                                                        |
| `POST /user/mfa/recovery-codes` | `code`                         | Replaces the recovery codes                                                                                         |

`user_metadata` is the user's to change, so never decide what they may do from it. `app_metadata` is set with the secret key only, and is in every access token.

## Keys

`GET /jwks.json` is the public key set. A new key is published an hour before it signs, and an old one stays until its last token has ended.

## Manage users

With `Authorization: Bearer <AUTH_SECRET_KEY>`. These calls are refused when no secret key is set, and browsers are not allowed to make them.

| Call                                 | Body                                                             | What it does                                                                                                                                                                                                      |
| ------------------------------------ | ---------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /admin/users`                   |                                                                  | Newest first. Takes `limit` (up to 200), `cursor` and `email`. Only `"next_cursor": null` ends the list                                                                                                           |
| `POST /admin/users`                  | `email`, `name`?, `password`?, `app_metadata`?, `user_metadata`? | Adds a user. The address counts as confirmed                                                                                                                                                                      |
| `GET /admin/users/{id}`              |                                                                  | One user                                                                                                                                                                                                          |
| `PATCH /admin/users/{id}`            | Any of those, and `disabled`                                     | A new address, a new password or `disabled` ends their sessions. A new address also forgets their providers                                                                                                       |
| `DELETE /admin/users/{id}`           |                                                                  | Removes the user and everything the server keeps about them                                                                                                                                                       |
| `POST /admin/users/{id}/sign-out`    |                                                                  | Ends their sessions                                                                                                                                                                                               |
| `DELETE /admin/users/{id}/mfa`       |                                                                  | Turns off their second factor, for someone who lost it                                                                                                                                                            |
| `DELETE /admin/users/{id}/providers` |                                                                  | Forgets the providers they signed in with, and ends their sessions. A provider that still vouches for their address is joined again at its next sign-in, so for a stolen address change `email` or set `disabled` |
| `POST /admin/keys/rotate`            | `revoke`?                                                        | Makes a new signing key. With `revoke`, every access token signed so far stops working                                                                                                                            |
