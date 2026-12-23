import { sql } from "kysely";
import type { Mfa } from "./accounts/mfa";
import { HOUR } from "./constants";
import type { Database } from "./database/database";
import type { Logger } from "./logger";
import type { SigningKeys } from "./tokens/signing-keys";

export interface MaintenanceOptions {
  readonly database: Database;
  readonly keys: SigningKeys;
  readonly mfa: Mfa;
  readonly logger: Logger;
}

async function sweep(database: Database): Promise<void> {
  const now = sql<Date>`now()`;
  await database.deleteFrom("flows").where("expiresAt", "<=", now).execute();
  await database.deleteFrom("sessions").where("expiresAt", "<=", now).execute();
  await database
    .deleteFrom("refresh_tokens")
    .where("expiresAt", "<=", now)
    .execute();
  await database
    .deleteFrom("attempt_counts")
    .where("resetsAt", "<=", now)
    .execute();
  await database
    .deleteFrom("verifications")
    .where("expiresAt", "<=", now)
    .execute();
}

/** Once at start, where a failure stops the server, then every hour. */
export async function startMaintenance(options: MaintenanceOptions) {
  const run = async () => {
    await options.keys.maintain();
    await sweep(options.database);
  };
  await run();
  await options.mfa.sealAgain();
  const timer = setInterval(() => {
    run().catch((error) =>
      options.logger.error({ err: error }, "the hourly clean-up failed"),
    );
  }, HOUR);
  return () => clearInterval(timer);
}
