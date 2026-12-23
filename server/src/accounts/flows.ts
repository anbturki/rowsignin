import { sql } from "kysely";
import { z } from "zod";
import { AUTH_METHODS, HOUR, MINUTE } from "../constants";
import type { Database, Tx } from "../database/database";
import {
  hashOf,
  isEqual,
  newCode,
  newToken,
  type Vault,
} from "../security/secrets";

const redirect = z.object({
  to: z.string(),
  challenge: z.string(),
  state: z.string().optional(),
});
/** Where the app gets its one-time code, and the PKCE challenge the code is bound to. */
export type AppRedirect = z.output<typeof redirect>;

const methods = z.array(z.enum(AUTH_METHODS));

/** A sign-in step that waits for the person, each with what it needs to go on. */
const PAYLOADS = {
  /** Holds the password until the address is confirmed, so no account exists that its owner did not confirm. */
  sign_up: z.object({
    name: z.string(),
    passwordHash: z.string(),
    redirect: redirect.optional(),
  }),
  email_sign_in: z.object({ redirect: redirect.optional() }),
  password_reset: z.object({ redirect: redirect.optional() }),
  mfa: z.object({ methods, redirect: redirect.optional() }),
  provider: z.object({ redirect }),
  handover: z.object({ methods, challenge: z.string() }),
} as const;
export type FlowKind = keyof typeof PAYLOADS;
export type FlowPayload<K extends FlowKind> = z.output<(typeof PAYLOADS)[K]>;

const LIFETIMES_MS = {
  sign_up: HOUR,
  email_sign_in: 15 * MINUTE,
  password_reset: 30 * MINUTE,
  mfa: 10 * MINUTE,
  provider: 10 * MINUTE,
  handover: 2 * MINUTE,
} as const satisfies Record<FlowKind, number>;

const MAX_ATTEMPTS = 5;

export interface Flow<K extends FlowKind> {
  readonly id: string;
  readonly kind: K;
  readonly email: string | null;
  readonly userId: string | null;
  readonly payload: FlowPayload<K>;
}

export interface NewFlow<K extends FlowKind> {
  readonly kind: K;
  readonly email?: string;
  readonly userId?: string;
  readonly payload: FlowPayload<K>;
}

interface Row {
  readonly id: string;
  readonly kind: string;
  readonly email: string | null;
  readonly userId: string | null;
  readonly payload: unknown;
}

function flowOf<K extends FlowKind>(row: Row, kind: K): Flow<K> {
  const payload = PAYLOADS[kind].parse(row.payload) as FlowPayload<K>;
  return { id: row.id, kind, email: row.email, userId: row.userId, payload };
}

/** Single-use secrets in one table. Only hashes are stored, and a flow is spent by deleting its row, so two requests cannot both win. */
export class Flows {
  constructor(
    private readonly database: Database,
    private readonly vault: Vault,
  ) {}

  /** `token` alone completes the flow: hand it to nobody but the person or app it is for. */
  async start<K extends FlowKind>(flow: NewFlow<K>): Promise<string> {
    const token = newToken();
    await this.#insert(flow, { tokenHash: hashOf(token) });
    return token;
  }

  /** An emailed flow: the link's `token` and the `code` go in the email, and only the `handle`, which needs the code, to the caller. */
  async startEmailed<K extends FlowKind>(flow: NewFlow<K>) {
    const token = newToken();
    const handle = newToken();
    const code = newCode();
    const handleHash = hashOf(handle);
    await this.#insert(flow, {
      tokenHash: hashOf(token),
      handleHash,
      codeHash: this.vault.hashCode(code, handleHash),
    });
    return { token, handle, code };
  }

  #insert<K extends FlowKind>(
    flow: NewFlow<K>,
    secrets: { tokenHash: string; handleHash?: string; codeHash?: string },
  ) {
    return this.database
      .insertInto("flows")
      .values({
        kind: flow.kind,
        email: flow.email ?? null,
        userId: flow.userId ?? null,
        payload: JSON.stringify(flow.payload),
        attempts: 0,
        expiresAt: new Date(Date.now() + LIFETIMES_MS[flow.kind]),
        tokenHash: secrets.tokenHash,
        handleHash: secrets.handleHash ?? null,
        codeHash: secrets.codeHash ?? null,
      })
      .execute();
  }

  async #live(token: string) {
    return this.database
      .selectFrom("flows")
      .selectAll()
      .where("tokenHash", "=", hashOf(token))
      .where("expiresAt", ">", sql<Date>`now()`)
      .executeTakeFirst();
  }

  /** Reads a flow without spending it. */
  async peek<K extends FlowKind>(
    kinds: readonly K[],
    token: string,
  ): Promise<Flow<K> | undefined> {
    const row = await this.#live(token);
    const kind = kinds.find((candidate) => candidate === row?.kind);
    return row && kind && flowOf(row, kind);
  }

  async spend<K extends FlowKind>(
    kinds: readonly K[],
    token: string,
  ): Promise<Flow<K> | undefined> {
    const flow = await this.peek(kinds, token);
    return flow && (await this.#remove(flow.id)) ? flow : undefined;
  }

  /** True for the one caller that removed it. */
  async #remove(id: string): Promise<boolean> {
    const removed = await this.database
      .deleteFrom("flows")
      .where("id", "=", id)
      .returning("id")
      .executeTakeFirst();
    return removed !== undefined;
  }

  /** Spends the flow if the code is right. Each try counts before it is compared, and a flow takes only a few. */
  async spendCode<K extends FlowKind>(
    kinds: readonly K[],
    handle: string,
    code: string,
  ): Promise<Flow<K> | undefined> {
    const handleHash = hashOf(handle);
    const row = await this.database
      .updateTable("flows")
      .set({ attempts: sql`attempts + 1` })
      .where("handleHash", "=", handleHash)
      .where("kind", "in", kinds)
      .where("attempts", "<", MAX_ATTEMPTS)
      .where("expiresAt", ">", sql<Date>`now()`)
      .returningAll()
      .executeTakeFirst();
    const kind = kinds.find((candidate) => candidate === row?.kind);
    if (row === undefined || kind === undefined) return undefined;
    const expected = this.vault.hashCode(code, handleHash);
    if (!isEqual(row.codeHash ?? "", expected)) return undefined;
    return (await this.#remove(row.id)) ? flowOf(row, kind) : undefined;
  }

  /** Counts a try on a flow whose code is checked elsewhere. `undefined` once it is used up. */
  async attempt<K extends FlowKind>(
    kind: K,
    token: string,
  ): Promise<Flow<K> | undefined> {
    const row = await this.database
      .updateTable("flows")
      .set({ attempts: sql`attempts + 1` })
      .where("tokenHash", "=", hashOf(token))
      .where("kind", "=", kind)
      .where("attempts", "<", MAX_ATTEMPTS)
      .where("expiresAt", ">", sql<Date>`now()`)
      .returningAll()
      .executeTakeFirst();
    return row && flowOf(row, kind);
  }

  endAllOf(user: { id: string; email: string }): Promise<void> {
    return endFlowsOf(this.database, user);
  }
}

/** Ends every open step of one person, such as links sent before a password changed. */
export async function endFlowsOf(
  database: Database | Tx,
  user: { readonly id: string; readonly email: string },
): Promise<void> {
  await database
    .deleteFrom("flows")
    .where((where) =>
      where.or([
        where("userId", "=", user.id),
        where("email", "=", user.email),
      ]),
    )
    .execute();
}
