import { type SelectQueryBuilder, sql } from "kysely";
import { z } from "zod";
import type { Database, Metadata, Tables, Tx } from "../database/database";
import { refuse } from "../errors";
import { endSessionsOf, type User } from "../tokens/sessions";
import { endFlowsOf } from "./flows";

/** The provider name Better Auth keeps a password under. */
export const PASSWORD_PROVIDER = "credential";
const NOBODY = "00000000-0000-0000-0000-000000000000";
const UNIQUE_VIOLATION = "23505";

export interface NewUser {
  readonly email: string;
  readonly name?: string;
  readonly passwordHash?: string;
  readonly appMetadata?: Metadata;
  readonly userMetadata?: Metadata;
}

export interface UserChange {
  readonly email?: string;
  readonly name?: string;
  readonly appMetadata?: Metadata;
  readonly userMetadata?: Metadata;
  readonly isDisabled?: boolean;
  readonly passwordHash?: string;
}

export interface UserPage {
  readonly users: readonly User[];
  readonly nextCursor: string | null;
}

const cursorSchema = z.tuple([z.string(), z.uuid()]);

function cursorOf(createdAt: string, id: string): string {
  return Buffer.from(JSON.stringify([createdAt, id])).toString("base64url");
}

function readCursor(cursor: string): z.output<typeof cursorSchema> {
  try {
    const text = Buffer.from(cursor, "base64url").toString("utf8");
    return cursorSchema.parse(JSON.parse(text));
  } catch (cause) {
    refuse("unprocessable", { cause });
  }
}

const isDuplicate = (error: unknown) =>
  error instanceof Error && "code" in error && error.code === UNIQUE_VIOLATION;

const json = (value: Metadata | undefined) =>
  value === undefined
    ? undefined
    : sql<Metadata>`${JSON.stringify(value)}::jsonb`;

/** Everyone in this table owns their address: they confirmed it, a provider vouched for it, or an administrator did. */
export class Users {
  constructor(private readonly database: Database) {}

  byId(id: string): Promise<User | undefined> {
    return this.database
      .selectFrom("users")
      .selectAll()
      .where("id", "=", id)
      .executeTakeFirst();
  }

  byEmail(email: string): Promise<User | undefined> {
    return this.database
      .selectFrom("users")
      .selectAll()
      .where("email", "=", email)
      .executeTakeFirst();
  }

  /** Asks the database for an unknown person too, so that both take as long. */
  async passwordHashOf(userId: string = NOBODY): Promise<string | undefined> {
    const account = await this.database
      .selectFrom("accounts")
      .select("password")
      .where("userId", "=", userId)
      .where("providerId", "=", PASSWORD_PROVIDER)
      .executeTakeFirst();
    return account?.password ?? undefined;
  }

  /** `undefined` when the address is taken. */
  async add(user: NewUser): Promise<User | undefined> {
    return this.database.transaction().execute(async (tx) => {
      const added = await tx
        .insertInto("users")
        .values({
          email: user.email,
          name: user.name ?? "",
          emailVerified: true,
          appMetadata: json(user.appMetadata) ?? null,
          userMetadata: json(user.userMetadata) ?? null,
          disabledAt: null,
        })
        .onConflict((conflict) => conflict.column("email").doNothing())
        .returningAll()
        .executeTakeFirst();
      if (added !== undefined && user.passwordHash !== undefined) {
        await this.#addPassword(tx, added.id, user.passwordHash);
      }
      return added;
    });
  }

  async #addPassword(tx: Tx, userId: string, password: string): Promise<void> {
    await tx
      .insertInto("accounts")
      .values({
        userId,
        accountId: userId,
        providerId: PASSWORD_PROVIDER,
        password,
        updatedAt: new Date(),
      })
      .execute();
  }

  async setPassword(userId: string, password: string): Promise<void> {
    await this.database
      .transaction()
      .execute((tx) => this.#putPassword(tx, userId, password));
  }

  async #putPassword(tx: Tx, userId: string, password: string): Promise<void> {
    // Locks the person, so two changes at once cannot add two passwords.
    await this.#lock(tx, userId);
    await tx
      .updateTable("users")
      .set({ updatedAt: new Date() })
      .where("id", "=", userId)
      .execute();
    const changed = await tx
      .updateTable("accounts")
      .set({ password, updatedAt: new Date() })
      .where("userId", "=", userId)
      .where("providerId", "=", PASSWORD_PROVIDER)
      .returning("id")
      .execute();
    if (!changed.length) await this.#addPassword(tx, userId, password);
  }

  #lock(tx: Tx, userId: string): Promise<User | undefined> {
    return tx
      .selectFrom("users")
      .selectAll()
      .where("id", "=", userId)
      .forUpdate()
      .executeTakeFirst();
  }

  /** Forgets every provider the person signed in with. */
  async unlink(
    userId: string,
    database: Database | Tx = this.database,
  ): Promise<void> {
    await database
      .deleteFrom("accounts")
      .where("userId", "=", userId)
      .where("providerId", "!=", PASSWORD_PROVIDER)
      .execute();
  }

  /** A new address, a new password or a disabled account ends, in the same step, what was started with the old one. */
  async change(id: string, change: UserChange): Promise<User> {
    try {
      return await this.database
        .transaction()
        .execute((tx) => this.#change(tx, id, change));
    } catch (error) {
      if (isDuplicate(error)) refuse("email_taken");
      throw error;
    }
  }

  async #change(tx: Tx, id: string, change: UserChange): Promise<User> {
    const before = (await this.#lock(tx, id)) ?? refuse("user_not_found");
    const disabledAt = change.isDisabled ? new Date() : null;
    const user = await tx
      .updateTable("users")
      .set({
        name: change.name,
        email: change.email,
        appMetadata: json(change.appMetadata),
        userMetadata: json(change.userMetadata),
        disabledAt: change.isDisabled === undefined ? undefined : disabledAt,
        updatedAt: new Date(),
      })
      .where("id", "=", id)
      .returningAll()
      .executeTakeFirstOrThrow();
    const { passwordHash } = change;
    if (passwordHash !== undefined) {
      await this.#putPassword(tx, id, passwordHash);
    }
    const hasMoved = user.email !== before.email;
    if (hasMoved) await this.unlink(id, tx);
    if (hasMoved || passwordHash !== undefined || change.isDisabled) {
      await endFlowsOf(tx, before);
      await endSessionsOf(tx, id);
    }
    return user;
  }

  async remove(id: string): Promise<void> {
    const removed = await this.database
      .deleteFrom("users")
      .where("id", "=", id)
      .returning("id")
      .executeTakeFirst();
    if (removed === undefined) refuse("user_not_found");
  }

  /** Newest first. */
  async list(options: {
    readonly limit: number;
    readonly cursor?: string;
    readonly email?: string;
  }): Promise<UserPage> {
    const { limit, cursor, email } = options;
    // The cursor carries every microsecond, which a JavaScript date would drop.
    const exact = sql<string>`"createdAt"::text`.as("exactCreatedAt");
    let query: SelectQueryBuilder<Tables, "users", User> = this.database
      .selectFrom("users")
      .selectAll();
    if (email !== undefined) query = query.where("email", "=", email);
    if (cursor !== undefined) {
      const [createdAt, id] = readCursor(cursor);
      query = query.where(
        sql<boolean>`("createdAt", id) < (${createdAt}::timestamptz, ${id}::uuid)`,
      );
    }
    const rows = await query
      .select(exact)
      .orderBy("createdAt", "desc")
      .orderBy("id", "desc")
      .limit(limit + 1)
      .execute();
    const page = rows.slice(0, limit);
    const last = page.at(-1);
    const hasMore = rows.length > limit && last !== undefined;
    return {
      users: page,
      nextCursor: hasMore ? cursorOf(last.exactCreatedAt, last.id) : null,
    };
  }
}
