const ANY_HOST = "true";
const NO_HOST = "false";

/** The mail library lets these options in the address win over the server's own. */
const REFUSED_OPTIONS = [
  "host",
  "ignoreTLS",
  "opportunisticTLS",
  "proxy",
  "requireTLS",
  "secure",
  "secured",
  "service",
] as const;

export function isUsableMailServer(address: string): boolean {
  const { hostname, searchParams } = new URL(address);
  return (
    hostname !== "" && !REFUSED_OPTIONS.some((name) => searchParams.has(name))
  );
}

const plainName = (host: string) => host.toLowerCase().replace(/^\[|\]$/g, "");

/** Whether email may travel unencrypted, or undefined when the list leaves out the mail server's host. */
export function plaintextRuleOf(
  address: string,
  allowed: string,
): boolean | undefined {
  const { protocol, hostname } = new URL(address);
  if (protocol === "smtps:" || allowed === NO_HOST) return false;
  if (allowed === ANY_HOST) return true;
  const hosts = allowed.split(",").map((host) => plainName(host.trim()));
  return hosts.includes(plainName(hostname)) ? true : undefined;
}
