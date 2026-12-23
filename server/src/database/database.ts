import {
  type Generated,
  Kysely,
  PostgresDialect,
  type Transaction,
} from "kysely";
import pg from "pg";
import type { Logger } from "../logger";
import { DATABASE_SCHEMA } from "./engine-tables";

export type Metadata = Readonly<Record<string, unknown>>;

interface UserTable {
  id: Generated<string>;
  name: string;
  email: string;
  emailVerified: boolean;
  createdAt: Generated<Date>;
  updatedAt: Generated<Date>;
  appMetadata: Metadata | null;
  userMetadata: Metadata | null;
  disabledAt: Date | null;
}

interface SessionTable {
  id: Generated<string>;
  userId: string;
  token: string;
  createdAt: Generated<Date>;
  updatedAt: Date;
  expiresAt: Date;
  endsAt: Date | null;
  authenticatedAt: Date | null;
  amr: string | null;
  ipAddress: string | null;
  userAgent: string | null;
}

interface AccountTable {
  id: Generated<string>;
  userId: string;
  providerId: string;
  accountId: string;
  password: string | null;
  createdAt: Generated<Date>;
  updatedAt: Date;
}

interface RefreshTokenTable {
  id: Generated<string>;
  sessionId: string;
  tokenHash: string;
  expiresAt: Date;
  usedAt: Date | null;
}

interface FlowTable {
  id: Generated<string>;
  kind: string;
  tokenHash: string;
  handleHash: string | null;
  codeHash: string | null;
  attempts: number;
  email: string | null;
  userId: string | null;
  payload: unknown;
  expiresAt: Date;
}

interface TotpFactorTable {
  id: Generated<string>;
  userId: string;
  sealedSecret: string;
  confirmedAt: Date | null;
  /** `bigint`, which the driver reads as text. */
  lastStep: number | string;
  failures: number;
  lockedUntil: Date | null;
}

interface RecoveryCodeTable {
  id: Generated<string>;
  userId: string;
  codeHash: string;
}

interface SigningKeyTable {
  id: string;
  sealedPrivateJwk: string;
  activeAt: Date;
  retiresAt: Date | null;
}

interface AttemptCountTable {
  id: Generated<string>;
  key: string;
  count: number;
  resetsAt: Date;
}

interface VerificationTable {
  id: Generated<string>;
  expiresAt: Date;
}

export interface Tables {
  users: UserTable;
  sessions: SessionTable;
  accounts: AccountTable;
  refresh_tokens: RefreshTokenTable;
  flows: FlowTable;
  totp_factors: TotpFactorTable;
  recovery_codes: RecoveryCodeTable;
  signing_keys: SigningKeyTable;
  attempt_counts: AttemptCountTable;
  verifications: VerificationTable;
}

export type Database = Kysely<Tables>;
export type Tx = Transaction<Tables>;

export interface DatabaseOptions {
  readonly url: string;
  readonly poolSize: number;
  readonly logger: Logger;
}

/** The app's logins can write to `public`, and a function planted there must never run as this one. Every table is named with its schema. */
export const SEARCH_PATH = "pg_catalog,pg_temp";

export function openDatabase(options: DatabaseOptions) {
  const pool = new pg.Pool({
    connectionString: options.url,
    options: `-c search_path=${SEARCH_PATH}`,
    max: options.poolSize,
    connectionTimeoutMillis: 5000,
    statement_timeout: 15_000,
    application_name: "rowsignin",
  });
  const onError = (error: Error) =>
    options.logger.warn({ err: error }, "a database connection closed");
  pool.on("error", onError);
  /** The pool listens only to idle connections, and an error nobody listens to ends the process. */
  pool.on("connect", (client) => client.on("error", onError));
  const dialect = new PostgresDialect({ pool });
  const database = new Kysely<Tables>({ dialect }).withSchema(DATABASE_SCHEMA);
  return { pool, dialect, database };
}
