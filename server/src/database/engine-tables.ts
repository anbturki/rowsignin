import type { BetterAuthOptions } from "better-auth";
import type { Dialect } from "kysely";
import { signInSchema } from "./schema-plugin";

export const DATABASE_SCHEMA = "auth";

/** What decides the tables and columns: shared by the running server and the schema CLI, so the two cannot differ. */
export function engineTablesOf(dialect: Dialect) {
  return {
    database: {
      dialect,
      type: "postgres",
      schemaName: DATABASE_SCHEMA,
      transaction: true,
    },
    advanced: { database: { generateId: "uuid" } },
    user: { modelName: "users" },
    session: { modelName: "sessions" },
    account: { modelName: "accounts" },
    verification: { modelName: "verifications" },
    plugins: [signInSchema],
  } satisfies BetterAuthOptions;
}
