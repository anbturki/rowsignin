import { betterAuth } from "better-auth";
import { PostgresDialect } from "kysely";
import { Pool } from "pg";
import { engineTablesOf } from "./src/database/engine-tables";

/**
 * Input for the Better Auth CLI only (`bun run schema:generate`). It compares
 * with the database it is given: an empty one yields the whole schema, one
 * migrated to the last file yields the next.
 */
export const auth = betterAuth({
  baseURL: "http://localhost",
  secret: crypto.randomUUID() + crypto.randomUUID(),
  telemetry: { enabled: false },
  ...engineTablesOf(
    new PostgresDialect({
      pool: new Pool({ connectionString: process.env.SCHEMA_DATABASE_URL }),
    }),
  ),
});
