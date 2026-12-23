# rowsignin

The TypeScript client for [rowsignin](https://github.com/anbturki/rowsignin), a sign-in server that keeps your users in your own Postgres. It has no dependencies.

```sh
npm install rowsignin@next
```

Alpha: anything may change between versions.

Send people to the server's own pages, and take them back:

```ts
import { SignInClient } from "rowsignin";

const auth = new SignInClient({
  url: "https://auth.example.com",
  storage: window.localStorage,
});

// On a button. The address must be one of the server's AUTH_REDIRECT_URLS.
location.assign(
  await auth.pageUrl({ redirectTo: "https://app.example.com/callback" }),
);

// On the page they come back to.
const session = await auth.finishRedirect(location.href);
```

Or build your own pages:

```ts
const { session, mfa } = await auth.signInWithPassword(email, password);
if (mfa) await auth.verifyMfa(mfa.mfaToken, codeFromTheirApp);
```

Call your API. The token is refreshed when it is about to end:

```ts
await fetch("https://api.example.com/notes", {
  headers: { authorization: `Bearer ${await auth.accessToken()}` },
});
```

Without `storage`, the session is kept in memory and a reload ends it. With `localStorage` it survives, and any script that runs on your page can read it: keep a strict content security policy.

Manage users from your own server:

```ts
import { AdminClient } from "rowsignin";

const admin = new AdminClient({ url, secretKey });
const user = await admin.createUser({ email: "alice@example.com" });
await admin.updateUser(user.id, { app_metadata: { plan: "pro" } });
```

A refusal throws a `SignInError` with a stable `code` and the HTTP `status`.

Provided as is, with no promised support. Apache-2.0.
