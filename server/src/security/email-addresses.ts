import { readFileSync } from "node:fs";
import { join } from "node:path";

const LIST = join(
  import.meta.dir,
  "../../data/disposable-email-domains/list.txt",
);
/** Forwarding services people keep using, which the list counts as throwaway. */
const PRIVACY_RELAYS: ReadonlySet<string> = new Set([
  "addy.io",
  "aleeas.com",
  "anonaddy.com",
  "anonaddy.me",
  "duck.com",
  "mozmail.com",
  "passinbox.com",
  "passmail.com",
  "passmail.net",
  "privaterelay.appleid.com",
  "simplelogin.co",
  "simplelogin.com",
  "slmail.me",
  "slmails.com",
]);

function isListed(domain: string, domains: ReadonlySet<string>): boolean {
  const labels = domain.split(".");
  return labels.some((_, index) => domains.has(labels.slice(index).join(".")));
}

/** Whether an address belongs to a service that hands out throwaway mailboxes. Never, unless the setting is on. */
export function disposableCheck(isOn: boolean): (email: string) => boolean {
  if (!isOn) return () => false;
  const domains = new Set(readFileSync(LIST, "utf8").trim().split("\n"));
  return (email) => {
    const domain = email.slice(email.lastIndexOf("@") + 1);
    return !isListed(domain, PRIVACY_RELAYS) && isListed(domain, domains);
  };
}
