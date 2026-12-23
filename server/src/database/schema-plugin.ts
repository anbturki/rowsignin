import type { BetterAuthPlugin } from "better-auth";

/** Deleted with the user, so no row outlives the account it belongs to. */
const ownedByUser = {
  model: "user",
  field: "id",
  onDelete: "cascade",
} as const;

/**
 * The tables this server adds beside Better Auth's own. Declared as a plugin
 * so that one CLI run writes the SQL for all of them (`bun run schema:generate`).
 */
export const signInSchema = {
  id: "sign-in-schema",
  schema: {
    user: {
      fields: {
        appMetadata: { type: "json", required: false, input: false },
        userMetadata: { type: "json", required: false, input: false },
        disabledAt: { type: "date", required: false, input: false },
      },
    },
    session: {
      fields: {
        amr: { type: "string", required: false, input: false },
        authenticatedAt: { type: "date", required: false, input: false },
        endsAt: { type: "date", required: false, input: false },
      },
    },
    refreshToken: {
      modelName: "refresh_tokens",
      fields: {
        sessionId: {
          type: "string",
          required: true,
          index: true,
          references: { model: "session", field: "id", onDelete: "cascade" },
        },
        tokenHash: { type: "string", required: true, unique: true },
        expiresAt: { type: "date", required: true },
        usedAt: { type: "date", required: false },
      },
    },
    flow: {
      modelName: "flows",
      fields: {
        kind: { type: "string", required: true },
        tokenHash: { type: "string", required: true, unique: true },
        handleHash: { type: "string", required: false, unique: true },
        codeHash: { type: "string", required: false },
        attempts: { type: "number", required: true },
        email: { type: "string", required: false, index: true },
        userId: {
          type: "string",
          required: false,
          index: true,
          references: ownedByUser,
        },
        payload: { type: "json", required: true },
        expiresAt: { type: "date", required: true, index: true },
      },
    },
    totpFactor: {
      modelName: "totp_factors",
      fields: {
        userId: {
          type: "string",
          required: true,
          unique: true,
          references: ownedByUser,
        },
        sealedSecret: { type: "string", required: true },
        confirmedAt: { type: "date", required: false },
        lastStep: { type: "number", required: true, bigint: true },
        failures: { type: "number", required: true },
        lockedUntil: { type: "date", required: false },
      },
    },
    recoveryCode: {
      modelName: "recovery_codes",
      fields: {
        userId: {
          type: "string",
          required: true,
          index: true,
          references: ownedByUser,
        },
        codeHash: { type: "string", required: true, unique: true },
      },
    },
    signingKey: {
      modelName: "signing_keys",
      fields: {
        sealedPrivateJwk: { type: "string", required: true },
        activeAt: { type: "date", required: true },
        retiresAt: { type: "date", required: false },
      },
    },
    attemptCount: {
      modelName: "attempt_counts",
      fields: {
        key: { type: "string", required: true, unique: true },
        count: { type: "number", required: true },
        resetsAt: { type: "date", required: true, index: true },
      },
    },
  },
} as const satisfies BetterAuthPlugin;
