import { randomBytes } from "node:crypto";
import { type AuthMethod, MINUTE } from "../constants";
import type { Database, Tx } from "../database/database";
import { refuse } from "../errors";
import { hashOf, type Vault } from "../security/secrets";
import {
  base32Of,
  matchingStep,
  newTotpSecret,
  totpUriOf,
} from "../security/totp";
import type { Session, Sessions, User } from "../tokens/sessions";

const RECOVERY_CODES = 10;
const RECOVERY_CODE_BYTES = 10;
const MAX_FAILURES = 10;
const LOCK_MS = 15 * MINUTE;
/** A stolen access token alone must not be able to change how an account is protected. */
const FRESH_MS = 10 * MINUTE;
const TOTP_CODE = /^\d{6}$/;

const sealOwnerOf = (userId: string) => `totp:${userId}`;

/** Typed by hand: 16 letters and digits in groups of four, read without case or separators. */
const newRecoveryCode = () =>
  (base32Of(randomBytes(RECOVERY_CODE_BYTES)).match(/.{4}/g) ?? []).join("-");
const recoveryHashOf = (code: string) =>
  hashOf(code.toUpperCase().replace(/[^A-Z2-7]/g, ""));

export function requireFresh(session: Session): void {
  const provedAt = session.authenticatedAt?.getTime() ?? 0;
  if (Date.now() - provedAt > FRESH_MS) refuse("fresh_sign_in_required");
}

export interface MfaOptions {
  readonly database: Database;
  readonly vault: Vault;
  readonly sessions: Sessions;
  readonly appName: string;
}

export class Mfa {
  constructor(private readonly options: MfaOptions) {}

  async isOn(userId: string): Promise<boolean> {
    const factor = await this.options.database
      .selectFrom("totp_factors")
      .select("id")
      .where("userId", "=", userId)
      .where("confirmedAt", "is not", null)
      .executeTakeFirst();
    return factor !== undefined;
  }

  async enrol(user: User, session: Session) {
    requireFresh(session);
    if (await this.isOn(user.id)) refuse("mfa_already_on");
    const secret = newTotpSecret();
    const factor = {
      sealedSecret: this.options.vault.seal(
        secret.toString("base64url"),
        sealOwnerOf(user.id),
      ),
      confirmedAt: null,
      lastStep: 0,
      failures: 0,
      lockedUntil: null,
    };
    await this.options.database
      .insertInto("totp_factors")
      .values({ userId: user.id, ...factor })
      .onConflict((conflict) =>
        conflict
          .column("userId")
          .doUpdateSet(factor)
          .where("totp_factors.confirmedAt", "is", null),
      )
      .execute();
    return {
      secret: base32Of(secret),
      uri: totpUriOf(secret, this.options.appName, user.email),
    };
  }

  /** Turns the factor on with its first code. Other sessions end, since they were proved without it. */
  async confirm(user: User, session: Session, code: string) {
    requireFresh(session);
    if (await this.isOn(user.id)) refuse("mfa_already_on");
    const isRight = await this.options.database
      .transaction()
      .execute((tx) => this.#checkTotp(tx, user.id, code, true));
    if (!isRight) refuse("code_invalid");
    const recoveryCodes = await this.#replaceRecoveryCodes(user.id);
    await this.options.sessions.end(session, "others");
    const stronger = await this.options.sessions.strengthen(session, "totp");
    return { recoveryCodes, session: stronger };
  }

  /** The method that was proved, or `undefined`. Failures count per person across every sign-in, and too many lock the factor for a while. */
  async prove(userId: string, code: string): Promise<AuthMethod | undefined> {
    return this.options.database.transaction().execute(async (tx) => {
      if (TOTP_CODE.test(code)) {
        const isRight = await this.#checkTotp(tx, userId, code, false);
        return isRight ? "totp" : undefined;
      }
      const isRight = await this.#checkRecoveryCode(tx, userId, code);
      return isRight ? "recovery_code" : undefined;
    });
  }

  async #factorOf(tx: Tx, userId: string) {
    const factor = await tx
      .selectFrom("totp_factors")
      .selectAll()
      .where("userId", "=", userId)
      .forUpdate()
      .executeTakeFirst();
    const isLocked = (factor?.lockedUntil?.getTime() ?? 0) > Date.now();
    return isLocked ? undefined : factor;
  }

  async #count(tx: Tx, userId: string, failures: number): Promise<void> {
    const isTooMany = failures >= MAX_FAILURES;
    await tx
      .updateTable("totp_factors")
      .set({
        failures: isTooMany ? 0 : failures,
        lockedUntil: isTooMany ? new Date(Date.now() + LOCK_MS) : null,
      })
      .where("userId", "=", userId)
      .execute();
  }

  async #checkTotp(
    tx: Tx,
    userId: string,
    code: string,
    isEnrolling: boolean,
  ): Promise<boolean> {
    const factor = await this.#factorOf(tx, userId);
    const isEnrolled = factor?.confirmedAt != null;
    if (factor === undefined || isEnrolled === isEnrolling) return false;
    const opened = this.options.vault.open(
      factor.sealedSecret,
      sealOwnerOf(userId),
    );
    const secret = Buffer.from(opened, "base64url");
    const step = matchingStep(secret, code, Number(factor.lastStep));
    if (step === undefined) {
      await this.#count(tx, userId, factor.failures + 1);
      return false;
    }
    await tx
      .updateTable("totp_factors")
      .set({
        lastStep: step,
        failures: 0,
        confirmedAt: factor.confirmedAt ?? new Date(),
      })
      .where("id", "=", factor.id)
      .execute();
    return true;
  }

  async #checkRecoveryCode(
    tx: Tx,
    userId: string,
    code: string,
  ): Promise<boolean> {
    const factor = await this.#factorOf(tx, userId);
    if (factor?.confirmedAt == null) return false;
    const spent = await tx
      .deleteFrom("recovery_codes")
      .where("userId", "=", userId)
      .where("codeHash", "=", recoveryHashOf(code))
      .returning("id")
      .executeTakeFirst();
    const isRight = spent !== undefined;
    await this.#count(tx, userId, isRight ? 0 : factor.failures + 1);
    return isRight;
  }

  async #replaceRecoveryCodes(userId: string): Promise<string[]> {
    const codes = Array.from({ length: RECOVERY_CODES }, newRecoveryCode);
    await this.options.database.transaction().execute(async (tx) => {
      await tx
        .deleteFrom("recovery_codes")
        .where("userId", "=", userId)
        .execute();
      await tx
        .insertInto("recovery_codes")
        .values(
          codes.map((code) => ({ userId, codeHash: recoveryHashOf(code) })),
        )
        .execute();
    });
    return codes;
  }

  async #requireCode(userId: string, code: string): Promise<void> {
    if (!(await this.isOn(userId))) refuse("mfa_not_on");
    const method = await this.prove(userId, code);
    if (method === undefined) refuse("code_invalid");
  }

  async renewRecoveryCodes(userId: string, code: string): Promise<string[]> {
    await this.#requireCode(userId, code);
    return this.#replaceRecoveryCodes(userId);
  }

  async turnOff(userId: string, code: string): Promise<void> {
    await this.#requireCode(userId, code);
    await this.remove(userId);
  }

  async remove(userId: string): Promise<void> {
    await this.options.database.transaction().execute(async (tx) => {
      await tx
        .deleteFrom("totp_factors")
        .where("userId", "=", userId)
        .execute();
      await tx
        .deleteFrom("recovery_codes")
        .where("userId", "=", userId)
        .execute();
    });
  }

  /** Seals again what an older encryption key sealed. */
  async sealAgain(): Promise<void> {
    const { database, vault } = this.options;
    const rows = await database
      .selectFrom("totp_factors")
      .select(["id", "userId", "sealedSecret"])
      .execute();
    for (const row of rows) {
      if (vault.isCurrent(row.sealedSecret)) continue;
      const owner = sealOwnerOf(row.userId);
      await database
        .updateTable("totp_factors")
        .set({
          sealedSecret: vault.seal(vault.open(row.sealedSecret, owner), owner),
        })
        .where("id", "=", row.id)
        .where("sealedSecret", "=", row.sealedSecret)
        .execute();
    }
  }
}
