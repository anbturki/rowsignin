import { sql } from "kysely";
import { HOUR, MINUTE } from "../constants";
import type { Database } from "../database/database";
import { refuse } from "../errors";
import { countedNetworksOf } from "./client-address";
import { hashOf } from "./secrets";

interface Limit {
  readonly max: number;
  readonly windowMs: number;
  /** How many times the limit a whole IPv6 /48 may take. */
  readonly wideShare?: number;
}

const WIDE_SHARE = 10;

/** Per caller's address, per email address, or both together. Shared by every replica, since the counts are in the database. */
export const LIMITS = {
  /** Every public call that can guess or cost something. */
  address: { max: 300, windowMs: 10 * MINUTE },
  /** Wrong passwords from one address for one account. */
  passwordHere: { max: 10, windowMs: 15 * MINUTE },
  /** Wrong passwords for one account from anywhere. */
  passwordAnywhere: { max: 100, windowMs: HOUR },
  /** Emails one address may cause. */
  emailsFrom: { max: 30, windowMs: HOUR },
  /** Emails one address may cause to one person. */
  emailsHere: { max: 6, windowMs: HOUR, wideShare: 2 },
  /** Emails one person may be sent, whoever asks. */
  emailsAnywhere: { max: 30, windowMs: HOUR },
  /** Wrong secret keys from one address. */
  secretKey: { max: 20, windowMs: 10 * MINUTE },
} as const satisfies Record<string, Limit>;
export type LimitName = keyof typeof LIMITS;

export class RateLimits {
  constructor(private readonly database: Database) {}

  /** Counts one try, and refuses once the window is full. */
  async #take(
    name: LimitName,
    subject: readonly string[],
    share = 1,
  ): Promise<void> {
    const { max, windowMs } = LIMITS[name];
    const key = hashOf([name, ...subject].join("\n"));
    const resetsAt = new Date(Date.now() + windowMs);
    const isOver = sql<boolean>`attempt_counts."resetsAt" <= now()`;
    const row = await this.database
      .insertInto("attempt_counts")
      .values({ key, count: 1, resetsAt })
      .onConflict((conflict) =>
        conflict.column("key").doUpdateSet({
          count: sql`case when ${isOver} then 1 else attempt_counts.count + 1 end`,
          resetsAt: sql`case when ${isOver} then excluded."resetsAt" else attempt_counts."resetsAt" end`,
        }),
      )
      .returning(["count", "resetsAt"])
      .executeTakeFirstOrThrow();
    if (row.count <= max * share) return;
    const waitMs = row.resetsAt.getTime() - Date.now();
    refuse("rate_limited", {
      retryAfterSeconds: Math.max(Math.ceil(waitMs / 1000), 1),
    });
  }

  async #takeFrom(
    name: LimitName,
    address: string,
    ...subject: readonly string[]
  ): Promise<void> {
    const { wideShare = WIDE_SHARE }: Limit = LIMITS[name];
    for (const { network, share } of countedNetworksOf(address, wideShare)) {
      await this.#take(name, [network, ...subject], share);
    }
  }

  takeAddress(address: string): Promise<void> {
    return this.#takeFrom("address", address);
  }

  takeSecretKey(address: string): Promise<void> {
    return this.#takeFrom("secretKey", address);
  }

  async takeEmail(address: string, email: string): Promise<void> {
    await this.#takeFrom("emailsFrom", address);
    await this.#takeFrom("emailsHere", address, email);
    await this.#take("emailsAnywhere", [email]);
  }

  async takePassword(address: string, email: string): Promise<void> {
    await this.#takeFrom("passwordHere", address, email);
    await this.#take("passwordAnywhere", [email]);
  }
}
