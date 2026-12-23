import { type BlockList, isIP } from "node:net";

const FORWARDED_HEADER = "x-forwarded-for";

export const familyOf = (address: string) =>
  isIP(address) === 6 ? "ipv6" : "ipv4";
const withoutMapping = (address: string) =>
  address.replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i, "");

/**
 * Who is calling. A forwarded address counts only when the connection comes
 * from a proxy named in the settings, and then the last one a named proxy did
 * not add: everything to its left is the caller's own claim.
 */
export function clientAddressOf(
  peer: string,
  headers: Headers,
  trustedProxies: BlockList,
): string {
  const isTrusted = (address: string) =>
    trustedProxies.check(address, familyOf(address));
  let current = withoutMapping(peer);
  const forwarded = (headers.get(FORWARDED_HEADER) ?? "").split(",");
  for (const entry of forwarded.reverse()) {
    if (isIP(current) === 0 || !isTrusted(current)) return current;
    const next = withoutMapping(entry.trim());
    if (isIP(next) === 0) return current;
    current = next;
  }
  return current;
}

function groupsOf(address: string): string[] {
  const [head = "", tail] = address.split("%")[0]?.split("::") ?? [];
  const left = head === "" ? [] : head.split(":");
  if (tail === undefined) return left;
  const right = tail === "" ? [] : tail.split(":");
  const gap = Array<string>(Math.max(8 - left.length - right.length, 0));
  return [...left, ...gap.fill("0"), ...right];
}

/** The networks a caller counts by, narrowest first, and how many times the limit each may take. One IPv6 customer holds a /64 at least and often a /48. */
export function countedNetworksOf(address: string, wideShare: number) {
  if (isIP(address) !== 6) return [{ network: address, share: 1 }];
  const groups = groupsOf(address).map((group) => Number.parseInt(group, 16));
  return [
    { network: groups.slice(0, 4).join(":"), share: 1 },
    { network: groups.slice(0, 3).join(":"), share: wideShare },
  ];
}
