import type { ErrorCode } from "../../client/src/error-codes";

export type { ErrorCode };

interface Refusal {
  readonly status: number;
  readonly message: string;
}

export const REFUSALS = {
  bad_request: { status: 400, message: "This request could not be read." },
  unauthorized: { status: 401, message: "Sign in first." },
  access_token_invalid: {
    status: 401,
    message: "This access token is not valid. Refresh it, or sign in again.",
  },
  secret_key_required: {
    status: 401,
    message: "This call needs the secret key.",
  },
  origin_not_allowed: {
    status: 403,
    message: "This form was sent from another site.",
  },
  not_found: { status: 404, message: "There is nothing at this path." },
  user_not_found: { status: 404, message: "There is no user with this id." },
  email_taken: {
    status: 409,
    message: "Another user has this email address.",
  },
  email_not_allowed: {
    status: 422,
    message: "Use an email address that is not a throwaway one.",
  },
  sign_up_closed: { status: 403, message: "New accounts are closed." },
  payload_too_large: { status: 413, message: "This request is too large." },
  unprocessable: {
    status: 422,
    message: "A value in this request is missing or not one it takes.",
  },
  password_too_weak: {
    status: 422,
    message: "Choose a longer or less common password.",
  },
  redirect_not_allowed: {
    status: 422,
    message: "This redirect address is not on the server's list.",
  },
  credentials_invalid: {
    status: 401,
    message: "The email address or password is wrong.",
  },
  code_invalid: {
    status: 401,
    message: "This code is wrong or has expired.",
  },
  link_invalid: {
    status: 401,
    message: "This link has expired or was already used.",
  },
  grant_invalid: {
    status: 401,
    message: "This sign-in has ended. Sign in again.",
  },
  account_disabled: { status: 403, message: "This account is disabled." },
  fresh_sign_in_required: {
    status: 403,
    message: "Sign in again first: this change needs a recent sign-in.",
  },
  mfa_already_on: {
    status: 409,
    message: "This account already has an authenticator app.",
  },
  mfa_not_on: {
    status: 409,
    message: "This account has no authenticator app.",
  },
  provider_not_found: {
    status: 404,
    message: "This sign-in provider is not set up.",
  },
  provider_email_unverified: {
    status: 403,
    message: "The provider has not verified your email address.",
  },
  provider_failed: {
    status: 502,
    message: "The provider did not complete the sign-in. Try again.",
  },
  rate_limited: { status: 429, message: "Too many tries. Wait a little." },
  internal: { status: 500, message: "Something went wrong on the server." },
  unavailable: {
    status: 503,
    message: "The server cannot answer right now. Try again shortly.",
  },
} as const satisfies Record<ErrorCode, Refusal>;

export interface AppErrorOptions {
  readonly retryAfterSeconds?: number;
  /** For the server's log only. */
  readonly cause?: unknown;
}

/** The one error a refusal is thrown as; anything else is answered as `internal`, its message never sent. */
export class AppError extends Error {
  readonly status: number;
  readonly retryAfterSeconds: number | undefined;

  constructor(
    readonly code: ErrorCode,
    options: AppErrorOptions = {},
  ) {
    super(REFUSALS[code].message, { cause: options.cause });
    this.name = "AppError";
    this.status = REFUSALS[code].status;
    this.retryAfterSeconds = options.retryAfterSeconds;
  }
}

export function refuse(code: ErrorCode, options?: AppErrorOptions): never {
  throw new AppError(code, options);
}
