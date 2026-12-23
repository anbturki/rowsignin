import { type Selectable, sql } from "kysely";
import {
  AUTH_METHODS,
  type AuthMethod,
  DAY,
  SECOND,
  SIGN_OUT_SCOPES,
  type SignOutScope,
} from "../constants";
import type { Database, Tables, Tx } from "../database/database";
import { refuse } from "../errors";
import { hashOf, newToken, type Vault } from "../security/secrets";
import type { AccessTokens } from "./access-tokens";

/** Two requests or a lost answer may use one refresh token again. Later than this, it means the token was copied. */
const REPEAT_WINDOW_MS = 10 * SECOND;
const MAX_USER_AGENT_LENGTH = 300;

export type User = Selectable<Tables["users"]>;
export type Session = Selectable<Tables["sessions"]>;

export interface Caller {
  readonly address: string;
  readonly userAgent: string;
}

export interface Tokens {
  readonly accessToken: string;
  readonly expiresIn: number;
  readonly refreshToken: string;
  readonly user: User;
}

export interface SessionsOptions {
  readonly database: Database;
  readonly accessTokens: AccessTokens;
  readonly vault: Vault;
  readonly idleDays: number;
  readonly maxDays: number;
}

export function methodsOf(session: Session): AuthMethod[] {
  const names = (session.amr ?? "").split(" ");
  return AUTH_METHODS.filter((method) => names.includes(method));
}

export class Sessions {
  constructor(private readonly options: SessionsOptions) {}

  #expiryOf(endsAt: Date): Date {
    const idleAt = Date.now() + this.options.idleDays * DAY;
    return new Date(Math.min(idleAt, endsAt.getTime()));
  }

  async start(
    user: User,
    methods: readonly AuthMethod[],
    caller: Caller,
  ): Promise<Tokens> {
    const now = new Date();
    const endsAt = new Date(now.getTime() + this.options.maxDays * DAY);
    const { session, refreshToken } = await this.options.database
      .transaction()
      .execute(async (tx) => {
        await this.#requireUnchanged(tx, user);
        const session = await tx
          .insertInto("sessions")
          .values({
            userId: user.id,
            // Better Auth's column. Nothing here ever reads it as a credential.
            token: newToken(),
            updatedAt: now,
            authenticatedAt: now,
            expiresAt: this.#expiryOf(endsAt),
            endsAt,
            amr: methods.join(" "),
            ipAddress: caller.address,
            userAgent: caller.userAgent.slice(0, MAX_USER_AGENT_LENGTH),
          })
          .returningAll()
          .executeTakeFirstOrThrow();
        return { session, refreshToken: await this.#addRefresh(tx, session) };
      });
    return this.#tokensOf(user, session, refreshToken);
  }

  /** Waits for a change to the person that is under way, and refuses if there was one since they were read. */
  async #requireUnchanged(tx: Tx, user: User): Promise<void> {
    const now = await tx
      .selectFrom("users")
      .select("updatedAt")
      .where("id", "=", user.id)
      .forShare()
      .executeTakeFirst();
    if (now?.updatedAt.getTime() !== user.updatedAt.getTime()) {
      refuse("grant_invalid");
    }
  }

  async #addRefresh(
    tx: Tx,
    session: Session,
    token = newToken(),
  ): Promise<string> {
    await tx
      .insertInto("refresh_tokens")
      .values({
        sessionId: session.id,
        tokenHash: hashOf(token),
        expiresAt: this.#expiryOf(session.endsAt ?? session.expiresAt),
        usedAt: null,
      })
      .execute();
    return token;
  }

  async #tokensOf(
    user: User,
    session: Session,
    refreshToken: string,
  ): Promise<Tokens> {
    return {
      accessToken: await this.sign(user, session),
      expiresIn: this.options.accessTokens.seconds,
      refreshToken,
      user,
    };
  }

  sign(user: User, session: Session): Promise<string> {
    return this.options.accessTokens.sign({
      userId: user.id,
      sessionId: session.id,
      email: user.email,
      methods: methodsOf(session),
      appMetadata: user.appMetadata ?? {},
    });
  }

  /** RFC 9700 section 4.14.2: each refresh token works once, and one used again ends the whole session. A quick repeat gets the same new token, so a session never has two lines that hide each other. */
  async refresh(token: string): Promise<Tokens> {
    const next = await this.options.database
      .transaction()
      .execute((tx) => this.#rotate(tx, token));
    if (next === undefined) refuse("grant_invalid");
    return this.#tokensOf(next.user, next.session, next.refreshToken);
  }

  /** Answers instead of throwing, so that ending the session is not rolled back. */
  async #rotate(tx: Tx, token: string) {
    const find = tx
      .selectFrom("refresh_tokens")
      .selectAll()
      .where("tokenHash", "=", hashOf(token))
      .where("expiresAt", ">", sql<Date>`now()`);
    const found = await find.executeTakeFirst();
    if (found === undefined) return undefined;
    // The session first, as a sign-out locks them, or the two could deadlock.
    await tx
      .selectFrom("sessions")
      .select("id")
      .where("id", "=", found.sessionId)
      .forUpdate()
      .execute();
    const used = await find.forUpdate().executeTakeFirst();
    if (used === undefined) return undefined;
    const live = await this.#liveSession(tx, used.sessionId);
    if (live === undefined) return undefined;
    const { usedAt } = used;
    const sinceUse = usedAt === null ? 0 : Date.now() - usedAt.getTime();
    if (sinceUse >= REPEAT_WINDOW_MS) {
      await tx
        .deleteFrom("sessions")
        .where("id", "=", used.sessionId)
        .execute();
      return undefined;
    }
    const session = await tx
      .updateTable("sessions")
      .set({
        updatedAt: new Date(),
        expiresAt: this.#expiryOf(
          live.session.endsAt ?? live.session.expiresAt,
        ),
      })
      .where("id", "=", live.session.id)
      .returningAll()
      .executeTakeFirst();
    if (session === undefined) return undefined;
    const refreshToken = this.options.vault.successorOf(token);
    if (usedAt === null) {
      await tx
        .updateTable("refresh_tokens")
        .set({ usedAt: new Date() })
        .where("id", "=", used.id)
        .execute();
      await this.#addRefresh(tx, session, refreshToken);
    }
    return { user: live.user, session, refreshToken };
  }

  async #liveSession(database: Database | Tx, sessionId: string) {
    const session = await database
      .selectFrom("sessions")
      .selectAll()
      .where("id", "=", sessionId)
      .where("expiresAt", ">", sql<Date>`now()`)
      .executeTakeFirst();
    if (session === undefined) return undefined;
    const user = await database
      .selectFrom("users")
      .selectAll()
      .where("id", "=", session.userId)
      .where("disabledAt", "is", null)
      .executeTakeFirst();
    return user && { session, user };
  }

  /** Who an access token speaks for. The session is read each time, so one that was ended stops here at once. */
  async authenticate(accessToken: string) {
    const claims = await this.options.accessTokens.verify(accessToken);
    const live = await this.#liveSession(
      this.options.database,
      claims.sessionId,
    );
    if (live === undefined || live.user.id !== claims.userId) {
      refuse("access_token_invalid");
    }
    return live;
  }

  async end(session: Session, scope: SignOutScope): Promise<void> {
    const [one, others] = SIGN_OUT_SCOPES;
    let query = this.options.database
      .deleteFrom("sessions")
      .where("userId", "=", session.userId);
    if (scope === one) query = query.where("id", "=", session.id);
    if (scope === others) query = query.where("id", "!=", session.id);
    await query.execute();
  }

  endAllOf(userId: string): Promise<void> {
    return endSessionsOf(this.options.database, userId);
  }

  /** After a second factor or a password was proved within the session. */
  async strengthen(session: Session, method: AuthMethod): Promise<Session> {
    const methods = new Set([...methodsOf(session), method]);
    return this.options.database
      .updateTable("sessions")
      .set({ amr: [...methods].join(" "), authenticatedAt: new Date() })
      .where("id", "=", session.id)
      .returningAll()
      .executeTakeFirstOrThrow();
  }
}

export async function endSessionsOf(
  database: Database | Tx,
  userId: string,
): Promise<void> {
  await database.deleteFrom("sessions").where("userId", "=", userId).execute();
}
