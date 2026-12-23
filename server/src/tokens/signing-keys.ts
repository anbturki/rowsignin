import {
  createLocalJWKSet,
  exportJWK,
  generateKeyPair,
  importJWK,
  type JSONWebKeySet,
  type JWK,
} from "jose";
import { sql } from "kysely";
import { DAY, HOUR, MINUTE, SECOND } from "../constants";
import type { Database, Tx } from "../database/database";
import type { Vault } from "../security/secrets";

export const SIGNING_ALGORITHM = "ES256";
/** A new key is published this long before it signs, so a cached key set already has it. */
const PUBLISHED_AHEAD_MS = HOUR;
/** How long other replicas may keep using a key after it is revoked. */
const CACHE_MS = 10 * SECOND;
const LOCK_KEY = 384_020_002;

type SigningKey = Awaited<ReturnType<typeof importJWK>>;

interface KeySet {
  readonly readAt: number;
  readonly current: { readonly id: string; readonly key: SigningKey };
  readonly published: JSONWebKeySet;
  readonly resolve: ReturnType<typeof createLocalJWKSet>;
}

export interface SigningKeysOptions {
  readonly database: Database;
  readonly vault: Vault;
  readonly rotationDays: number;
  readonly accessTokenSeconds: number;
}

/** Read from the sealed key, never stored beside it: whoever can only write to the database cannot publish a key of their own. */
function publicOf({ kty, crv, x, y }: JWK, kid: string): JWK {
  return { kty, crv, x, y, kid, alg: SIGNING_ALGORITHM, use: "sig" };
}

const sealOwnerOf = (id: string) => `signing-key:${id}`;

export class SigningKeys {
  #cached: Promise<KeySet> | undefined;
  #expiresAt = 0;

  constructor(private readonly options: SigningKeysOptions) {}

  read(): Promise<KeySet> {
    if (this.#cached === undefined || this.#expiresAt <= Date.now()) {
      this.#expiresAt = Date.now() + CACHE_MS;
      this.#cached = this.#load();
      this.#cached.catch(() => this.#forget());
    }
    return this.#cached;
  }

  #forget(): void {
    this.#cached = undefined;
  }

  async #load(): Promise<KeySet> {
    const { database, vault } = this.options;
    const rows = await database
      .selectFrom("signing_keys")
      .selectAll()
      .where((where) =>
        where.or([
          where("retiresAt", "is", null),
          where("retiresAt", ">", sql<Date>`now()`),
        ]),
      )
      .orderBy("activeAt", "desc")
      .execute();
    const row = rows.find((candidate) => candidate.activeAt <= new Date());
    if (row === undefined) throw new Error("There is no active signing key.");
    const openKey = (each: (typeof rows)[number]) =>
      JSON.parse(
        vault.open(each.sealedPrivateJwk, sealOwnerOf(each.id)),
      ) as JWK;
    const privateJwk = openKey(row);
    const published = {
      keys: rows.map((each) => publicOf(openKey(each), each.id)),
    };
    return {
      readAt: Date.now(),
      current: {
        id: row.id,
        key: await importJWK(privateJwk, SIGNING_ALGORITHM),
      },
      published,
      resolve: createLocalJWKSet(published),
    };
  }

  async #add(tx: Tx, activeAt: Date): Promise<void> {
    const id = crypto.randomUUID();
    const pair = await generateKeyPair(SIGNING_ALGORITHM, {
      extractable: true,
    });
    const privateJwk = JSON.stringify(await exportJWK(pair.privateKey));
    await tx
      .insertInto("signing_keys")
      .values({
        id,
        sealedPrivateJwk: this.options.vault.seal(privateJwk, sealOwnerOf(id)),
        activeAt,
        retiresAt: null,
      })
      .execute();
  }

  /** Runs one change at a time across replicas. */
  #exclusively<T>(work: (tx: Tx) => Promise<T>): Promise<T> {
    return this.options.database.transaction().execute(async (tx) => {
      await sql`select pg_advisory_xact_lock(${LOCK_KEY})`.execute(tx);
      return work(tx);
    });
  }

  /** The old keys stay published until the last token they signed has expired. */
  async #replace(tx: Tx, activeAt: Date): Promise<void> {
    const lastTokenMs = this.options.accessTokenSeconds * SECOND + 5 * MINUTE;
    await tx
      .updateTable("signing_keys")
      .set({ retiresAt: new Date(activeAt.getTime() + lastTokenMs) })
      .where("retiresAt", "is", null)
      .execute();
    await this.#add(tx, activeAt);
  }

  /** Makes the first key, replaces one that is due, drops retired ones and seals again what an older encryption key sealed. */
  async maintain(): Promise<void> {
    await this.#exclusively(async (tx) => {
      await tx
        .deleteFrom("signing_keys")
        .where("retiresAt", "<=", sql<Date>`now()`)
        .execute();
      const newest = await tx
        .selectFrom("signing_keys")
        .select("activeAt")
        .where("retiresAt", "is", null)
        .executeTakeFirst();
      if (newest === undefined) return this.#add(tx, new Date());
      const dueAt = newest.activeAt.getTime() + this.options.rotationDays * DAY;
      if (dueAt <= Date.now()) {
        await this.#replace(tx, new Date(Date.now() + PUBLISHED_AHEAD_MS));
      }
      await this.#sealAgain(tx);
    });
    this.#forget();
  }

  async #sealAgain(tx: Tx): Promise<void> {
    const { vault } = this.options;
    const rows = await tx.selectFrom("signing_keys").selectAll().execute();
    for (const row of rows) {
      if (vault.isCurrent(row.sealedPrivateJwk)) continue;
      const owner = sealOwnerOf(row.id);
      const sealedPrivateJwk = vault.seal(
        vault.open(row.sealedPrivateJwk, owner),
        owner,
      );
      await tx
        .updateTable("signing_keys")
        .set({ sealedPrivateJwk })
        .where("id", "=", row.id)
        .execute();
    }
  }

  /** With `revoke`, for a key that leaked: the old keys leave the key set at once and every token they signed stops working. */
  async rotate(options: { readonly revoke: boolean }): Promise<void> {
    await this.#exclusively(async (tx) => {
      if (options.revoke) {
        await tx.deleteFrom("signing_keys").execute();
        return this.#add(tx, new Date());
      }
      return this.#replace(tx, new Date(Date.now() + PUBLISHED_AHEAD_MS));
    });
    this.#forget();
  }
}
