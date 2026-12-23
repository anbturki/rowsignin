export interface User {
  readonly id: string;
  readonly email: string;
  readonly name: string;
  /** Set with the secret key only. Also in every access token. */
  readonly app_metadata: Readonly<Record<string, unknown>>;
  /** Set by the user, so never decide what someone may do from it. */
  readonly user_metadata: Readonly<Record<string, unknown>>;
  readonly created_at: string;
  readonly disabled_at: string | null;
}

export interface Session {
  readonly accessToken: string;
  readonly refreshToken: string;
  /** When the access token ends, in milliseconds since 1970. */
  readonly expiresAt: number;
  readonly user: User;
}

/** A password or code was right, and the second factor is still to come: pass the token to `verifyMfa`. */
export interface MfaRequired {
  readonly mfaToken: string;
}

export type SignInResult =
  | { readonly session: Session; readonly mfa?: undefined }
  | { readonly session?: undefined; readonly mfa: MfaRequired };

/** Where the session is kept. `localStorage` fits, and so does anything with these three methods. */
export interface SessionStorage {
  getItem(key: string): string | null | Promise<string | null>;
  setItem(key: string, value: string): void | Promise<void>;
  removeItem(key: string): void | Promise<void>;
}

export interface TotpEnrolment {
  /** For typing into an authenticator app. */
  readonly secret: string;
  /** For showing as a QR code. */
  readonly uri: string;
}

export interface UserPage {
  readonly data: readonly User[];
  readonly next_cursor: string | null;
}

export interface NewUser {
  readonly email: string;
  readonly name?: string;
  readonly password?: string;
  readonly app_metadata?: Readonly<Record<string, unknown>>;
  readonly user_metadata?: Readonly<Record<string, unknown>>;
}

export type UserChange = Partial<NewUser> & { readonly disabled?: boolean };

export type SignOutScope = "session" | "others" | "all";
