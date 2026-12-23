import { createHmac } from "node:crypto";
import { join } from "node:path";
import pg from "pg";
import { SignInClient } from "../../client/src/client";

export const PORT = Number(process.env.TEST_SERVER_PORT ?? 3849);
export const URL_BASE = `http://127.0.0.1:${PORT}`;
export const API = `${URL_BASE}/auth/v1`;
export const APP = "http://localhost:5999/callback";
export const SECRET_KEY = "secret-key-for-tests-only-0123456789";
const ENCRYPTION_KEY = "encryption-key-for-tests-only-0123456789";

function required(name: string): string {
  const value = process.env[name];
  if (value === undefined) throw new Error(`Run "bun run test": no ${name}.`);
  return value;
}

export const database = new pg.Pool({
  connectionString: required("TEST_DATABASE_URL"),
  options: "-c search_path=pg_catalog,pg_temp",
});

export function launch(
  extra: Record<string, string>,
  stdout: "inherit" | "pipe" = "inherit",
) {
  return Bun.spawn(["bun", join(import.meta.dir, "../src/main.ts")], {
    env: {
      PATH: process.env.PATH,
      AUTH_PORT: String(PORT),
      AUTH_PUBLIC_URL: URL_BASE,
      AUTH_DATABASE_URL: required("TEST_DATABASE_URL"),
      AUTH_ENCRYPTION_KEY: ENCRYPTION_KEY,
      AUTH_SECRET_KEY: SECRET_KEY,
      AUTH_REDIRECT_URLS: APP,
      AUTH_SMTP_URL: required("TEST_SMTP_URL"),
      AUTH_SMTP_ALLOW_PLAINTEXT: "mail,127.0.0.1",
      AUTH_EMAIL_FROM: "Test <auth@example.com>",
      AUTH_TRUSTED_PROXIES: "localhost",
      AUTH_LOG_LEVEL: process.env.TEST_LOG_LEVEL ?? "error",
      ...extra,
    },
    stdout,
    stderr: "inherit",
  });
}

export async function startServer(extra: Record<string, string> = {}) {
  const child = launch(extra);
  for (let tries = 0; tries < 100; tries += 1) {
    const answer = await fetch(`${URL_BASE}/readyz`).catch(() => undefined);
    if (answer?.ok) return child;
    if (child.exitCode !== null) break;
    await Bun.sleep(100);
  }
  child.kill();
  throw new Error("The server did not start.");
}

/** A caller with an address of its own, so tests do not share a rate limit. */
export function newCaller() {
  const part = () => Math.floor(Math.random() * 250) + 1;
  const address = `198.18.${part()}.${part()}`;
  const send = (url: string, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    headers.set("x-forwarded-for", address);
    return fetch(url, { redirect: "manual", ...init, headers });
  };
  const post = (path: string, body: unknown, bearer = "") =>
    send(API + path, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${bearer}`,
      },
      body: JSON.stringify(body),
    });
  const form = (path: string, fields: Record<string, string>, cookie = "") =>
    send(URL_BASE + path, {
      method: "POST",
      headers: { origin: URL_BASE, cookie },
      body: new URLSearchParams(fields),
    });
  const client = () => new SignInClient({ url: URL_BASE, fetch: send });
  return { address, send, post, form, client };
}

export const newEmail = () => `person-${crypto.randomUUID()}@example.com`;
export const PASSWORD = "a quiet harbour at dawn";

interface MailList {
  readonly messages: readonly {
    readonly ID: string;
    readonly Subject: string;
  }[];
}

/** The newest email to an address whose subject has `words`, once it arrives. */
export async function emailTo(address: string, words: string) {
  const mailpit = required("TEST_MAILPIT_URL");
  const query = encodeURIComponent(`to:"${address}"`);
  for (let tries = 0; tries < 50; tries += 1) {
    const found = await fetch(`${mailpit}/api/v1/search?query=${query}`);
    const { messages } = (await found.json()) as MailList;
    const message = messages.find(({ Subject }) => Subject.includes(words));
    if (message !== undefined) {
      const answer = await fetch(`${mailpit}/api/v1/message/${message.ID}`);
      const { Text } = (await answer.json()) as { readonly Text: string };
      return {
        text: Text,
        code: /Code: (\d{8})/.exec(Text)?.[1] ?? "",
        link: /https?:\/\/\S+/.exec(Text)?.[0] ?? "",
      };
    }
    await Bun.sleep(100);
  }
  throw new Error(`No email "${words}" reached ${address}.`);
}

export async function signUp(caller = newCaller(), email = newEmail()) {
  const client = caller.client();
  const { flow } = await client.signUp({ email, password: PASSWORD });
  const { code } = await emailTo(email, "Confirm");
  const { session } = await client.verifyCode(flow, code);
  if (session === undefined) throw new Error("No session after sign-up.");
  return { caller, client, email, session };
}

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** RFC 6238, written apart from the server so that both cannot be wrong alike. `drift` is in steps of 30 seconds. */
export function totp(secret: string, drift = 0): string {
  let bits = "";
  for (const letter of secret) {
    bits += BASE32.indexOf(letter).toString(2).padStart(5, "0");
  }
  const bytes = bits.match(/.{8}/g)?.map((byte) => Number.parseInt(byte, 2));
  const counter = new DataView(new ArrayBuffer(8));
  counter.setUint32(4, Math.floor(Date.now() / 30_000) + drift);
  const mac = createHmac("sha1", Buffer.from(bytes ?? []))
    .update(new Uint8Array(counter.buffer))
    .digest();
  const offset = (mac[19] ?? 0) & 15;
  const value = (mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return String(value).padStart(6, "0");
}

export async function codeOf(response: Response): Promise<string> {
  const { code } = (await response.json()) as { readonly code: string };
  return code;
}
