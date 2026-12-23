export const SECOND = 1000;
export const MINUTE = 60 * SECOND;
export const HOUR = 60 * MINUTE;
export const DAY = 24 * HOUR;

export const API_PATH = "/auth/v1";
export const PAGES_PATH = "/auth";

export const PROVIDERS = [
  "google",
  "github",
  "microsoft",
  "gitlab",
  "discord",
  "oidc",
] as const;
export type ProviderId = (typeof PROVIDERS)[number];

export const SIGN_UP_MODES = ["open", "closed"] as const;
export type SignUpMode = (typeof SIGN_UP_MODES)[number];

/** How a session was proved, as the token's `amr` claim lists it. */
export const AUTH_METHODS = [
  "password",
  "email",
  "oauth",
  "totp",
  "recovery_code",
] as const;
export type AuthMethod = (typeof AUTH_METHODS)[number];

export const MFA_METHODS = ["totp", "recovery_code"] as const;
export type MfaMethod = (typeof MFA_METHODS)[number];

export const SIGN_OUT_SCOPES = ["session", "others", "all"] as const;
export type SignOutScope = (typeof SIGN_OUT_SCOPES)[number];

export const ACCESS_ROLE = "authenticated";
export const MAX_EMAIL_LENGTH = 254;
export const MAX_NAME_LENGTH = 200;
export const MAX_PASSWORD_LENGTH = 128;
/** The app metadata travels in every access token, and proxies cap headers near 8 KiB. */
export const MAX_METADATA_BYTES = 2048;
export const MAX_BODY_BYTES = 32 * 1024;

export const PROVIDER_NAMES = {
  google: "Google",
  github: "GitHub",
  microsoft: "Microsoft",
  gitlab: "GitLab",
  discord: "Discord",
} as const satisfies Record<Exclude<ProviderId, "oidc">, string>;
