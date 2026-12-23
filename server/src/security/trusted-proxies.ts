import { lookup } from "node:dns/promises";
import { BlockList, isIP } from "node:net";
import { SECOND } from "../constants";
import type { Logger } from "../logger";
import { familyOf } from "./client-address";

const REFRESH_MS = 30 * SECOND;
const HOST_NAME = /^(?=.{1,253}$)(?!.*\.\d+$)[a-z\d]([a-z\d.-]*[a-z\d])?$/i;
const BITS = { ipv4: 32, ipv6: 128 } as const;

const isHostName = (entry: string) =>
  isIP(entry) === 0 && !entry.includes("/") && HOST_NAME.test(entry);

function isRange(entry: string): boolean {
  const [network = "", bits, ...rest] = entry.split("/");
  if (isIP(network) === 0 || rest.length) return false;
  if (bits === undefined) return true;
  return /^\d{1,3}$/.test(bits) && Number(bits) <= BITS[familyOf(network)];
}

export const isProxyName = (entry: string) =>
  isRange(entry) || isHostName(entry);

function listOf(ranges: readonly string[]): BlockList {
  const list = new BlockList();
  for (const range of ranges) {
    const [network = "", bits] = range.split("/");
    const family = familyOf(network);
    list.addSubnet(network, Number(bits ?? BITS[family]), family);
  }
  return list;
}

/** The proxies named in the settings. A host name is looked up again and again, since a container's address changes when it restarts. */
export class TrustedProxies {
  #current: BlockList;
  readonly #ranges: readonly string[];
  readonly #hosts: readonly string[];
  readonly #lastFound = new Map<string, readonly string[]>();
  readonly #unresolved = new Set<string>();

  constructor(
    entries: readonly string[],
    private readonly logger: Logger,
  ) {
    this.#hosts = entries.filter(isHostName);
    this.#ranges = entries.filter((entry) => !isHostName(entry));
    this.#current = listOf(this.#ranges);
  }

  get current(): BlockList {
    return this.#current;
  }

  /** While a name does not resolve, its last addresses stay. */
  async #addressesOf(host: string): Promise<readonly string[]> {
    try {
      const found = await lookup(host, { all: true });
      const addresses = found.map(({ address }) => address);
      this.#lastFound.set(host, addresses);
      if (this.#unresolved.delete(host)) {
        this.logger.info({ host }, "a trusted proxy's name resolves now");
      }
      return addresses;
    } catch {
      if (!this.#unresolved.has(host)) {
        this.#unresolved.add(host);
        this.logger.warn({ host }, "a trusted proxy's name does not resolve");
      }
      return this.#lastFound.get(host) ?? [];
    }
  }

  async #resolve(): Promise<void> {
    const found = await Promise.all(
      this.#hosts.map((host) => this.#addressesOf(host)),
    );
    this.#current = listOf([...this.#ranges, ...found.flat()]);
  }

  /** Answers what stops it. */
  async start(): Promise<() => void> {
    if (!this.#hosts.length) return () => undefined;
    await this.#resolve();
    const timer = setInterval(() => this.#resolve(), REFRESH_MS);
    return () => clearInterval(timer);
  }
}
