import { refuse } from "../errors";

const LOOPBACK_HOSTS: ReadonlySet<string> = new Set([
  "localhost",
  "127.0.0.1",
  "[::1]",
]);
/** Schemes a browser runs or reads locally, never an app's own. */
const UNSAFE_SCHEMES: ReadonlySet<string> = new Set([
  "about:",
  "blob:",
  "data:",
  "file:",
  "filesystem:",
  "javascript:",
  "vbscript:",
  "view-source:",
]);
/** A control character, space, backslash or quote that parsers read differently, or a pattern the list does not support. */
const UNSAFE_CHARACTERS = /[^\x21-\x7e]|[\\"'<>*;,]/;

/** Whether an address may be on the list: complete, no fragment, https unless it is this machine or an app's own scheme. */
export function isUsableRedirect(address: string): boolean {
  if (UNSAFE_CHARACTERS.test(address) || !URL.canParse(address)) return false;
  const url = new URL(address);
  if (UNSAFE_SCHEMES.has(url.protocol)) return false;
  if (address.includes("#") || url.username !== "" || url.password !== "") {
    return false;
  }
  return url.protocol !== "http:" || LOOPBACK_HOSTS.has(url.hostname);
}

/** RFC 9700 section 4.1.3: the address is one on the list, character for character. */
export function checkRedirect(
  address: string,
  allowed: readonly string[],
): string {
  return allowed.includes(address) ? address : refuse("redirect_not_allowed");
}

/** Sources for the `form-action` policy, which also governs where a form's answer redirects. */
export function formTargetsOf(allowed: readonly string[]): string[] {
  const sources = allowed.map((address) => {
    const url = new URL(address);
    return url.origin === "null" ? url.protocol : url.origin;
  });
  return [...new Set(sources)];
}

export function webOriginsOf(allowed: readonly string[]): string[] {
  const origins = allowed.map((address) => new URL(address).origin);
  return origins.filter((origin) => origin !== "null");
}

export function withParameters(
  address: string,
  parameters: Readonly<Record<string, string | undefined>>,
): string {
  const url = new URL(address);
  for (const [name, value] of Object.entries(parameters)) {
    if (value !== undefined) url.searchParams.set(name, value);
  }
  return url.href;
}
