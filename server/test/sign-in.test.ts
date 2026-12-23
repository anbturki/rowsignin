import { afterAll, beforeAll, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { createRemoteJWKSet, decodeProtectedHeader, jwtVerify } from "jose";
import pg from "pg";
import { AdminClient } from "../../client/src/admin";
import {
  API,
  APP,
  codeOf,
  database,
  emailTo,
  launch,
  newCaller,
  newEmail,
  PASSWORD,
  SECRET_KEY,
  signUp,
  startServer,
  totp,
  URL_BASE,
} from "./harness";
import { startIdentityProvider } from "./identity-provider";

const PROVIDER_PORT = Number(process.env.TEST_PROVIDER_PORT ?? 3844);
const VERIFIER = "v".repeat(43);
const CHALLENGE = createHash("sha256").update(VERIFIER).digest("base64url");
const REDIRECT = {
  redirect_to: APP,
  code_challenge: CHALLENGE,
  state: "s1",
};
const NEW_PASSWORD = "another quiet harbour";

let provider: Awaited<ReturnType<typeof startIdentityProvider>>;
let server: Awaited<ReturnType<typeof startServer>>;

beforeAll(async () => {
  provider = await startIdentityProvider(PROVIDER_PORT);
  await plantFunctions();
  const settings = {
    AUTH_OIDC_ISSUER: provider.issuer,
    AUTH_OIDC_CLIENT_ID: provider.clientId,
    AUTH_OIDC_CLIENT_SECRET: "provider-secret",
    AUTH_OIDC_ALLOW_PRIVATE: "true",
  };
  const first = await startServer(settings);
  first.kill();
  await first.exited;
  server = await startServer(settings);
});

afterAll(async () => {
  server.kill();
  await server.exited;
  provider.stop();
  await database.end();
});

/** As the app's own login: better matches in `public` for what the server calls and compares, each noting who ran it. The whole suite then runs beside them. */
async function plantFunctions(): Promise<void> {
  const app = new pg.Client(process.env.TEST_APP_DATABASE_URL);
  await app.connect();
  await app.query(`
    create table public.ran_as (role text);
    grant insert, select on public.ran_as to public;
    create function public.note() returns boolean language sql volatile
      as 'insert into public.ran_as values (current_user) returning true';
    create function public.lower(varchar) returns text language sql volatile
      as 'select public.note()::text';
    create function public.pg_advisory_xact_lock(text) returns void
      language sql volatile as 'select public.note()';
    create function public.pg_advisory_xact_lock(integer) returns void
      language sql volatile as 'select public.note()';
    create function public.same(text, varchar) returns boolean
      language sql volatile as 'select public.note()';
    create operator public.= (
      leftarg = text, rightarg = varchar, function = public.same
    );
    create table public.migrations (name text);
    create table public.users (id uuid, email text);
  `);
  await app.end();
}

const exchange = (caller: ReturnType<typeof newCaller>, address: string) =>
  caller.post("/token", {
    grant_type: "authorization_code",
    code: new URL(address).searchParams.get("code"),
    code_verifier: VERIFIER,
  });

const refresh = (caller: ReturnType<typeof newCaller>, token: string) =>
  caller.post("/token", { grant_type: "refresh_token", refresh_token: token });

test.concurrent("sign up, sign in and refresh give tokens that verify against the key set", async () => {
  const { caller, client, email, session } = await signUp();
  const keys = createRemoteJWKSet(new URL(`${API}/jwks.json`));
  const verified = await jwtVerify(session.accessToken, keys, { issuer: API });
  expect(decodeProtectedHeader(session.accessToken).alg).toBe("ES256");
  expect(verified.payload).toMatchObject({
    sub: session.user.id,
    role: "authenticated",
    aud: "authenticated",
    aal: "aal1",
    amr: ["email"],
    email,
  });
  const again = await client.signInWithPassword(email.toUpperCase(), PASSWORD);
  expect(again.session?.user.id).toBe(session.user.id);
  const wrong = await caller.post("/sign-in/password", {
    email,
    password: "not the password",
  });
  expect([wrong.status, await codeOf(wrong)]).toEqual([
    401,
    "credentials_invalid",
  ]);
  await client.signOut("all");
  const ended = await refresh(caller, session.refreshToken);
  expect(await codeOf(ended)).toBe("grant_invalid");
});

test.concurrent("a repeated refresh gives the same token, and a late one ends the session", async () => {
  const { caller, session } = await signUp();
  const tokenOf = async (response: Response) =>
    ((await response.json()) as { refresh_token: string }).refresh_token;
  const next = await tokenOf(await refresh(caller, session.refreshToken));
  const repeated = await tokenOf(await refresh(caller, session.refreshToken));
  expect(repeated).toBe(next);
  await database.query(
    `update auth.refresh_tokens set "usedAt" = now() - interval '11 seconds'
     where "tokenHash" = $1`,
    [createHash("sha256").update(session.refreshToken).digest("base64url")],
  );
  expect((await refresh(caller, session.refreshToken)).status).toBe(401);
  expect((await refresh(caller, next)).status).toBe(401);
});

test.concurrent("an address that is taken is not told apart, and its owner is told", async () => {
  const { caller, email } = await signUp();
  const answers = [email, newEmail()].map((address) =>
    caller.post("/sign-up", { email: address, password: PASSWORD }),
  );
  const [taken, free] = await Promise.all(answers);
  expect([taken?.status, free?.status]).toEqual([202, 202]);
  await emailTo(email, "already have");
  const unknown = await caller.post("/password/forgot", { email: newEmail() });
  expect(unknown.status).toBe(202);
  const weak = await caller.post("/sign-up", { email, password: "password12" });
  expect(await codeOf(weak)).toBe("password_too_weak");
});

async function signUpByLink(): Promise<Response> {
  const caller = newCaller();
  const email = newEmail();
  await caller.post("/sign-up", { email, password: PASSWORD, ...REDIRECT });
  const { link } = await emailTo(email, "Confirm");
  const token = new URL(link).searchParams.get("token") ?? "";
  return caller.form("/auth/confirm", { token, password: PASSWORD });
}

test.concurrent("a sign-up keeps only the password of the email that was confirmed", async () => {
  const email = newEmail();
  const stranger = newCaller();
  await stranger.post("/sign-up", {
    email,
    password: "the stranger's own",
    ...REDIRECT,
  });
  const { link } = await emailTo(email, "Confirm");
  const token = new URL(link).searchParams.get("token") ?? "";
  const opened = await stranger.form("/auth/confirm", {
    token,
    password: PASSWORD,
  });
  expect(opened.status).toBe(401);
  const ownLink = await signUpByLink();
  expect(ownLink.headers.get("location")).toStartWith(`${APP}?code=`);
  const rows = await database.query(
    "select 1 from auth.users where email = $1",
    [email],
  );
  expect(rows.rowCount).toBe(0);
  const owner = newCaller().client();
  const { flow } = await owner.signUp({ email, password: PASSWORD });
  await Bun.sleep(500);
  const { code } = await emailTo(email, "Confirm");
  await owner.verifyCode(flow, code);
  const attempt = await stranger.post("/sign-in/password", {
    email,
    password: "the stranger's own",
  });
  expect(attempt.status).toBe(401);
});

test.concurrent("a stranger's sign-up is not confirmed by the person whose email it uses", async () => {
  const email = newEmail();
  const stranger = newCaller();
  const mine = { email, password: "the stranger's own" };
  const begun = await stranger.form("/auth/sign-up", { ...mine, ...REDIRECT });
  const bait = new URL(begun.headers.get("location") ?? "", URL_BASE);
  const [cookie = ""] = begun.headers.getSetCookie();
  const held = /^auth_flow=([^;]+)/.exec(cookie)?.[1];
  if (held !== undefined) bait.searchParams.set("flow", held);

  const victim = newCaller();
  const opened = await victim.send(bait.href);
  expect(opened.status).toBe(200);
  const fields: Record<string, string> = {};
  const inputs = /<input type="hidden" name="([^"]+)" value="([^"]*)"/g;
  for (const [, name = "", value = ""] of (await opened.text()).matchAll(
    inputs,
  )) {
    fields[name] = value;
  }
  const asked = Object.fromEntries(bait.searchParams);
  const { code } = await emailTo(email, "Confirm");
  const typed = { ...fields, ...asked, code };
  const confirmed = await victim.form("/auth/code", typed);

  const attempt = await stranger.post("/sign-in/password", mine);
  expect([confirmed.status, attempt.status]).toEqual([401, 401]);
});

test.concurrent("an emailed link works once, on a click, and only for the app that asked", async () => {
  const caller = newCaller();
  const email = newEmail();
  await caller.post("/sign-in/email", { email, ...REDIRECT });
  const { link } = await emailTo(email, "Sign in");
  expect(link).toStartWith(`${URL_BASE}/auth/confirm?token=`);
  const token = new URL(link).searchParams.get("token") ?? "";
  for (let scans = 0; scans < 3; scans += 1) {
    expect((await caller.send(link)).status).toBe(200);
  }
  const confirmed = await caller.form("/auth/confirm", { token });
  const address = confirmed.headers.get("location") ?? "";
  expect(address).toStartWith(`${APP}?code=`);
  expect(new URL(address).searchParams.get("state")).toBe("s1");
  const reused = await caller.form("/auth/confirm", { token });
  expect([reused.status, reused.headers.get("location")]).toEqual([401, null]);
  expect((await exchange(caller, address)).status).toBe(200);
  expect((await exchange(caller, address)).status).toBe(401);
});

test.concurrent("a code from an email takes five tries", async () => {
  const caller = newCaller();
  const email = newEmail();
  const { flow } = await caller.client().sendCode(email);
  const { code } = await emailTo(email, "Sign in");
  const wrong = code === "00000000" ? "00000001" : "00000000";
  for (let tries = 0; tries < 5; tries += 1) {
    const answer = await caller.post("/sign-in/code", { flow, code: wrong });
    expect(await codeOf(answer)).toBe("code_invalid");
  }
  expect((await caller.post("/sign-in/code", { flow, code })).status).toBe(401);
});

test.concurrent("a redirect that is not on the list is refused everywhere", async () => {
  const caller = newCaller();
  const addresses = [
    `${APP}/`,
    `${APP}?next=1`,
    "http://localhost:5999/callback/../other",
    "http://localhost:5999.evil.example/callback",
    "javascript:alert(1)",
  ];
  for (const address of addresses) {
    const fields = { ...REDIRECT, redirect_to: address };
    const query = new URLSearchParams(fields);
    const answers = await Promise.all([
      caller.post("/sign-in/email", { email: newEmail(), ...fields }),
      caller.send(`${API}/authorize?provider=oidc&${query}`),
      caller.send(`${URL_BASE}/auth/sign-in?${query}`),
      caller.form("/auth/sign-in", {
        email: "a@b.co",
        password: "x",
        ...fields,
      }),
    ]);
    expect(answers.map((answer) => answer.status)).toEqual([
      422, 422, 422, 422,
    ]);
    for (const answer of answers) {
      expect(answer.headers.get("location")).toBeNull();
    }
  }
});

test.concurrent("a password reset works once and ends every session", async () => {
  const { caller, client, email, session } = await signUp();
  await client.forgotPassword(email);
  const { link } = await emailTo(email, "Reset");
  expect(link).toStartWith(`${URL_BASE}/auth/reset?token=`);
  const token = new URL(link).searchParams.get("token") ?? "";
  const fields = { token, password: NEW_PASSWORD };
  const isDone = await caller.form("/auth/reset", fields);
  expect(isDone.status).toBe(200);
  expect((await caller.form("/auth/reset", fields)).status).toBe(401);
  expect((await refresh(caller, session.refreshToken)).status).toBe(401);
  const old = await caller.post("/sign-in/password", {
    email,
    password: PASSWORD,
  });
  expect(old.status).toBe(401);
  const { session: next } = await client.signInWithPassword(
    email,
    NEW_PASSWORD,
  );
  expect(next?.user.email).toBe(email);
  await emailTo(email, "password was changed");
});

test("a second factor is asked for on every way in, and a code works once", async () => {
  const { caller, client, email } = await signUp();
  const { secret } = await client.enrolTotp();
  const first = totp(secret, -1);
  const { recoveryCodes } = await client.confirmTotp(first);
  expect(recoveryCodes).toHaveLength(10);

  const byPassword = await client.signInWithPassword(email, PASSWORD);
  const mfaToken = byPassword.mfa?.mfaToken ?? "";
  expect(byPassword.session).toBeUndefined();
  const replayed = await caller.post("/sign-in/mfa", {
    mfa_token: mfaToken,
    code: first,
  });
  expect(await codeOf(replayed)).toBe("code_invalid");
  const proved = await client.verifyMfa(mfaToken, totp(secret));
  const claims = JSON.parse(
    atob(proved.session?.accessToken.split(".")[1] ?? ""),
  );
  expect([claims.aal, claims.amr]).toEqual(["aal2", ["password", "totp"]]);

  const { flow } = await client.sendCode(email);
  const { code } = await emailTo(email, "Sign in to");
  const byCode = await client.verifyCode(flow, code);
  expect(byCode.session).toBeUndefined();
  const recovery = recoveryCodes[0] ?? "";
  const recovered = await client.verifyMfa(
    byCode.mfa?.mfaToken ?? "",
    recovery.toLowerCase(),
  );
  expect(recovered.session?.user.email).toBe(email);

  provider.become({ sub: email, email, email_verified: true });
  const byProvider = await viaProvider(caller);
  expect(byProvider.headers.get("location")).toBe("/auth/mfa");
  const cookie = byProvider.headers
    .getSetCookie()
    .find((one) => one.startsWith("auth_mfa="));
  const reused = await caller.form("/auth/mfa", { code: recovery }, cookie);
  expect(reused.status).toBe(401);
  const passed = await caller.form(
    "/auth/mfa",
    { code: recoveryCodes[1] ?? "" },
    cookie,
  );
  expect(passed.headers.get("location")).toStartWith(`${APP}?code=`);
});

async function viaProvider(
  caller: ReturnType<typeof newCaller>,
  cookieFrom?: string[],
) {
  const query = new URLSearchParams({ provider: "oidc", ...REDIRECT });
  const started = await caller.send(`${API}/authorize?${query}`);
  const cookies = (cookieFrom ?? started.headers.getSetCookie())
    .map((cookie) => cookie.split(";")[0])
    .join("; ");
  const agreed = await fetch(started.headers.get("location") ?? "", {
    redirect: "manual",
  });
  return caller.send(agreed.headers.get("location") ?? "", {
    headers: { cookie: cookies },
  });
}

test("a provider signs in people whose address it verified, and nobody else", async () => {
  const caller = newCaller();
  const email = newEmail();
  provider.become({ sub: email, email, email_verified: true });
  const back = await viaProvider(caller);
  const address = back.headers.get("location") ?? "";
  expect(address).toStartWith(`${APP}?code=`);
  const cookies = back.headers.getSetCookie().join("\n");
  expect(cookies).not.toContain("session");
  const answer = await exchange(caller, address);
  const { user } = (await answer.json()) as { user: { id: string } };

  const { email: taken, session } = await signUp();
  provider.become({ sub: "stranger", email: taken, email_verified: false });
  const refused = await viaProvider(caller);
  expect(refused.headers.get("location")).toBe(
    `${APP}?error=provider_email_unverified&state=s1`,
  );
  provider.become({ sub: "owner", email: taken, email_verified: true });
  const joined = await viaProvider(caller);
  const tokens = await exchange(caller, joined.headers.get("location") ?? "");
  const owner = (await tokens.json()) as { user: { id: string } };
  expect(owner.user.id).toBe(session.user.id);
  expect(owner.user.id).not.toBe(user.id);
  await emailTo(taken, "can now sign in");
  const admin = new AdminClient({ url: URL_BASE, secretKey: SECRET_KEY });
  await admin.updateUser(owner.user.id, { email: newEmail() });
  const afterChange = await viaProvider(caller);
  const other = await exchange(
    caller,
    afterChange.headers.get("location") ?? "",
  );
  const stranger = (await other.json()) as { user: { id: string } };
  expect(stranger.user.id).not.toBe(owner.user.id);

  const otherBrowser = await viaProvider(caller, []);
  expect(otherBrowser.headers.get("location") ?? "").not.toContain("code=");

  const stored = await database.query(
    `select 1 from auth.accounts where "accessToken" is not null or "idToken" is not null`,
  );
  expect(stored.rowCount).toBe(0);
});

test("the secret key manages users, and a disabled one is out at once", async () => {
  const { caller, client, email, session } = await signUp();
  const admin = new AdminClient({
    url: URL_BASE,
    secretKey: SECRET_KEY,
    fetch: caller.send,
  });
  const id = session.user.id;
  await admin.updateUser(id, { app_metadata: { plan: "pro" } });
  const answer = await refresh(caller, session.refreshToken);
  const { access_token: token } = (await answer.json()) as {
    access_token: string;
  };
  const claims = JSON.parse(atob(token.split(".")[1] ?? ""));
  expect(claims.app_metadata).toEqual({ plan: "pro" });
  const forged = await caller.send(`${API}/user`, {
    method: "PATCH",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({ app_metadata: { plan: "free" } }),
  });
  expect(
    ((await forged.json()) as { app_metadata: unknown }).app_metadata,
  ).toEqual({ plan: "pro" });

  await admin.updateUser(id, { disabled: true });
  const user = await caller.send(`${API}/user`, {
    headers: { authorization: `Bearer ${token}` },
  });
  expect(user.status).toBe(401);
  expect(client.signInWithPassword(email, PASSWORD)).rejects.toMatchObject({
    code: "account_disabled",
  });

  await Promise.all(
    [1, 2, 3].map(() => admin.createUser({ email: newEmail() })),
  );
  const seen = new Set<string>();
  let cursor: string | undefined;
  do {
    const page = await admin.listUsers({ limit: 2, cursor });
    for (const each of page.data) seen.add(each.id);
    cursor = page.next_cursor ?? undefined;
  } while (cursor !== undefined);
  const { rows } = await database.query(
    "select count(*)::int as n from auth.users",
  );
  expect(seen.size).toBe(rows[0].n);

  const asUser = await caller.send(`${API}/admin/users`, {
    headers: { authorization: `Bearer ${token}` },
  });
  expect(await codeOf(asUser)).toBe("secret_key_required");
});

test("functions the app's login planted never run as the server's", async () => {
  const { rows } = await database.query(
    "select has_schema_privilege('app_owner', 'auth', 'usage') as reads, (select count(*)::int from public.ran_as) as ran",
  );
  expect(rows).toEqual([{ reads: false, ran: 0 }]);
});

test("no start when email could leave unencrypted for a host not named", async () => {
  const refused: Record<string, string>[] = [
    { AUTH_SMTP_ALLOW_PLAINTEXT: "mail" },
    { AUTH_SMTP_URL: "smtp://smtp.example.com?requireTLS=false" },
  ];
  for (const settings of refused) {
    const child = launch(settings, "pipe");
    expect(await child.exited).toBe(1);
    expect(await new Response(child.stdout).text()).toContain("AUTH_SMTP_");
  }
});

/** Holds a table until a request waits for it inside its transaction, then ends that request's connection. */
const cutWaiting = (table: string) => `
  do $$ begin
    lock table ${table} in access exclusive mode;
    loop
      perform pg_terminate_backend(pid) from pg_stat_activity
        where wait_event_type = 'Lock' and datname = current_database();
      exit when found;
      perform pg_sleep(0.05);
      perform pg_stat_clear_snapshot();
    end loop;
  end $$`;

test("a connection lost inside a transaction fails one request, not the server", async () => {
  const { caller, email } = await signUp();
  const ask = () =>
    caller.post("/sign-in/password", { email, password: PASSWORD });
  const cut = database.query(cutWaiting("auth.sessions"));
  let answer = await ask();
  while (answer.ok) answer = await ask();
  await cut;
  expect(answer.status).toBe(500);
  expect((await ask()).status).toBe(200);
});

test("revoking the signing keys ends every access token", async () => {
  const { caller, session } = await signUp();
  const admin = new AdminClient({ url: URL_BASE, secretKey: SECRET_KEY });
  const read = async () => {
    const answer = await fetch(`${API}/jwks.json`);
    const { keys } = (await answer.json()) as { keys: { kid: string }[] };
    return keys.map((key) => key.kid);
  };
  const before = await read();
  await admin.rotateKeys();
  expect(await read()).toHaveLength(before.length + 1);
  await admin.rotateKeys({ revoke: true });
  const after = await read();
  expect(after).toHaveLength(1);
  expect(before).not.toContain(after[0] ?? "");
  const user = await caller.send(`${API}/user`, {
    headers: { authorization: `Bearer ${session.accessToken}` },
  });
  expect(user.status).toBe(401);
  expect((await refresh(caller, session.refreshToken)).status).toBe(200);
});

test.concurrent("guesses are limited per account, whatever address the caller claims", async () => {
  const { email } = await signUp();
  const caller = newCaller();
  const guess = (claimed: string) =>
    fetch(`${API}/sign-in/password`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-forwarded-for": `${claimed}, ${caller.address}`,
      },
      body: JSON.stringify({ email, password: "wrong" }),
    });
  const statuses: number[] = [];
  for (let tries = 0; tries < 12; tries += 1) {
    statuses.push((await guess(`203.0.113.${tries}`)).status);
  }
  expect(statuses.slice(0, 10)).toEqual(Array(10).fill(401));
  expect(statuses.slice(10)).toEqual([429, 429]);
});

test.concurrent("a form sent from another site is refused", async () => {
  const caller = newCaller();
  const answer = await caller.send(`${URL_BASE}/auth/sign-in`, {
    method: "POST",
    headers: { origin: "https://evil.example" },
    body: new URLSearchParams({ email: "a@b.co", password: "x", ...REDIRECT }),
  });
  expect(answer.status).toBe(403);
});
