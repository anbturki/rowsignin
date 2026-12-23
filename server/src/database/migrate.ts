import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type pg from "pg";
import type { Logger } from "../logger";
import { SEARCH_PATH } from "./database";
import { DATABASE_SCHEMA } from "./engine-tables";

const DIRECTORY = join(import.meta.dir, "../../migrations");
/** Any fixed number: one server migrates while others wait. */
const LOCK_KEY = 384_020_001;
/** Postgres asks for `CREATE` on the database here even when the schema exists, so it is made apart. */
const CREATE_SCHEMA = /^create schema if not exists "auth";/;

async function prepare(client: pg.PoolClient): Promise<void> {
  const found = await client.query<{ isOurs: boolean }>(
    `select nspowner = (select oid from pg_catalog.pg_roles where rolname = current_user) as "isOurs"
     from pg_catalog.pg_namespace where nspname = $1`,
    [DATABASE_SCHEMA],
  );
  const [schema] = found.rows;
  if (schema === undefined) {
    await client.query(`create schema ${DATABASE_SCHEMA}`);
  } else if (!schema.isOurs) {
    throw new Error(
      `The schema "${DATABASE_SCHEMA}" belongs to another role. Its owner could read and change every account, so it must be the server's own login.`,
    );
  }
  await client.query(
    `create table if not exists ${DATABASE_SCHEMA}.migrations (
       name text primary key,
       applied_at timestamptz not null default now()
     )`,
  );
}

async function applyPending(client: pg.PoolClient): Promise<string[]> {
  const applied = await client.query<{ name: string }>(
    `select name from ${DATABASE_SCHEMA}.migrations`,
  );
  const known = new Set(applied.rows.map((row) => row.name));
  const pending = readdirSync(DIRECTORY)
    .filter((name) => name.endsWith(".sql") && !known.has(name))
    .sort();
  for (const name of pending) {
    const sql = readFileSync(join(DIRECTORY, name), "utf8");
    await client.query(sql.replace(CREATE_SCHEMA, ""));
    await client.query(
      `insert into ${DATABASE_SCHEMA}.migrations (name) values ($1)`,
      [name],
    );
  }
  return pending;
}

/** A pooler can drop what a connection asks for, without a word. */
async function requireSearchPath(client: pg.PoolClient): Promise<void> {
  const { rows } = await client.query<{ path: string }>(
    "select pg_catalog.current_setting('search_path') as path",
  );
  if (rows[0]?.path.replaceAll(" ", "") === SEARCH_PATH) return;
  throw new Error(
    "The database connection did not keep the server's search_path. Connect directly, or through a pooler that passes on `options`.",
  );
}

export async function migrate(pool: pg.Pool, logger: Logger): Promise<void> {
  const client = await pool.connect();
  try {
    await requireSearchPath(client);
    await client.query("begin");
    await client.query("select pg_catalog.pg_advisory_xact_lock($1::bigint)", [
      LOCK_KEY,
    ]);
    await prepare(client);
    const applied = await applyPending(client);
    await client.query("commit");
    if (applied.length) logger.info({ applied }, "database migrated");
  } catch (error) {
    await client.query("rollback").catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}
