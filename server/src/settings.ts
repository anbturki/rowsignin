import { readFileSync } from "node:fs";
import { z } from "zod";
import {
  API_PATH,
  PROVIDERS,
  type ProviderId,
  SIGN_UP_MODES,
} from "./constants";
import { isUsableMailServer, plaintextRuleOf } from "./email/mail-server";
import { LOG_LEVELS } from "./logger";
import { isUsableRedirect } from "./security/redirects";
import { isProxyName } from "./security/trusted-proxies";

const PREFIX = "AUTH_";
const FILE_SUFFIX = "_FILE";
const SECRET_MIN_LENGTH = 32;
const LOOPBACK_HOSTS: ReadonlySet<string> = new Set([
  "localhost",
  "127.0.0.1",
  "[::1]",
]);

type Variables = Readonly<Record<string, string | undefined>>;

const list = z
  .string()
  .default("")
  .transform((text) =>
    text
      .split(",")
      .map((item) => item.trim())
      .filter((item) => item !== ""),
  );
const flag = z
  .enum(["true", "false"])
  .default("false")
  .transform((value) => value === "true");
const text = z.string().min(1);

function whole(fallback: number, minimum: number, maximum: number) {
  return z.coerce.number().int().min(minimum).max(maximum).default(fallback);
}

function isPrivateLink(url: URL): boolean {
  return url.protocol === "https:" || LOOPBACK_HOSTS.has(url.hostname);
}

const isOrigin = (value: string) =>
  URL.canParse(value) && new URL(value).origin === value.replace(/\/$/, "");

const origin = z
  .string()
  .refine(isOrigin, "must be an origin, such as https://app.example.com")
  .transform((value) => new URL(value).origin);

const schema = z.object({
  PUBLIC_URL: origin.refine(
    (value) => isPrivateLink(new URL(value)),
    "must be https, except on this machine",
  ),
  PORT: whole(3840, 1, 65_535),
  LOG_LEVEL: z.enum(LOG_LEVELS).default("info"),
  APP_NAME: text.max(60).default("Your app"),

  DATABASE_URL: z
    .url({ protocol: /^postgres(ql)?$/ })
    .refine(
      (url) => !new URL(url).searchParams.has("options"),
      "must not set options, which the server sets itself",
    ),
  DATABASE_POOL_SIZE: whole(10, 2, 200),

  ENCRYPTION_KEY: z.string().min(SECRET_MIN_LENGTH),
  ENCRYPTION_KEY_PREVIOUS: z.string().min(SECRET_MIN_LENGTH).optional(),
  SECRET_KEY: z.string().min(SECRET_MIN_LENGTH).optional(),

  REDIRECT_URLS: list.pipe(
    z.array(
      z.string().refine(isUsableRedirect, {
        error: (issue) => `${issue.input} is not a full address to redirect to`,
      }),
    ),
  ),
  ALLOWED_ORIGINS: list.pipe(z.array(origin)),
  TRUSTED_PROXIES: list.pipe(
    z.array(
      z
        .string()
        .refine(isProxyName, "must be IP addresses, ranges or host names"),
    ),
  ),

  JWT_ISSUER: text.optional(),
  JWT_AUDIENCE: text.default("authenticated"),
  ACCESS_TOKEN_SECONDS: whole(600, 60, 3600),
  SESSION_IDLE_DAYS: whole(14, 1, 365),
  SESSION_MAX_DAYS: whole(90, 1, 3650),
  KEY_ROTATION_DAYS: whole(90, 1, 3650),

  SIGN_UP: z.enum(SIGN_UP_MODES).default("open"),
  PASSWORD_MIN_LENGTH: whole(10, 8, 64),
  BLOCK_DISPOSABLE_EMAILS: flag,

  SMTP_URL: z
    .url({ protocol: /^smtps?$/, abort: true })
    .refine(
      isUsableMailServer,
      "must name a host, and must not set the host, TLS or a proxy after a ?",
    ),
  SMTP_ALLOW_PLAINTEXT: text.default("false"),
  EMAIL_FROM: text,

  OIDC_NAME: text.max(60).default("Single sign-on"),
  OIDC_ISSUER: z.url({ protocol: /^https?$/ }).optional(),
  OIDC_ALLOW_PRIVATE: flag,
  MICROSOFT_TENANT_ID: text.default("common"),
  GITLAB_ISSUER: z.url({ protocol: /^https$/ }).optional(),
  GITLAB_CONFIRMS_EMAILS: flag,
});

export interface ProviderSettings {
  readonly id: ProviderId;
  readonly clientId: string;
  readonly clientSecret: string;
}

export type Settings = z.output<typeof schema> & {
  readonly issuer: string;
  readonly allowsPlaintextEmail: boolean;
  readonly providers: readonly ProviderSettings[];
};

/** Empty means not set, as compose files pass it. `<NAME>_FILE` names a file that holds the value. */
function variableOf(variables: Variables, name: string): string | undefined {
  const full = `${PREFIX}${name}`;
  const value = variables[full] || undefined;
  const path = variables[`${full}${FILE_SUFFIX}`] || undefined;
  if (path === undefined) return value;
  if (value !== undefined) {
    throw new Error(`Set ${full} or ${full}${FILE_SUFFIX}, not both.`);
  }
  return readFileSync(path, "utf8").trimEnd();
}

function providersOf(variables: Variables): ProviderSettings[] {
  return PROVIDERS.flatMap((id) => {
    const name = id.toUpperCase();
    const clientId = variableOf(variables, `${name}_CLIENT_ID`);
    const clientSecret = variableOf(variables, `${name}_CLIENT_SECRET`);
    if (clientId === undefined && clientSecret === undefined) return [];
    if (clientId === undefined || clientSecret === undefined) {
      throw new Error(
        `Set both ${PREFIX}${name}_CLIENT_ID and ${PREFIX}${name}_CLIENT_SECRET.`,
      );
    }
    return [{ id, clientId, clientSecret }];
  });
}

/** Names each wrong variable, never its value. */
export function readSettings(variables: Variables): Settings {
  const values = Object.keys(schema.shape).map((name) => [
    name,
    variableOf(variables, name),
  ]);
  const result = schema.safeParse(Object.fromEntries(values));
  if (!result.success) {
    const lines = result.error.issues.map(
      (issue) => `${PREFIX}${String(issue.path[0])}: ${issue.message}`,
    );
    throw new Error(`The settings are not complete.\n${lines.join("\n")}`);
  }
  const settings = result.data;
  const providers = providersOf(variables);
  const hasOidc = providers.some((provider) => provider.id === "oidc");
  if (hasOidc && settings.OIDC_ISSUER === undefined) {
    throw new Error(`Set ${PREFIX}OIDC_ISSUER.`);
  }
  if (settings.GITLAB_ISSUER && !settings.GITLAB_CONFIRMS_EMAILS) {
    throw new Error(
      `With ${PREFIX}GITLAB_ISSUER, make that GitLab confirm email addresses, then set ${PREFIX}GITLAB_CONFIRMS_EMAILS to true. Without it, anyone there could claim another person's address.`,
    );
  }
  const isPlainOidc =
    settings.OIDC_ISSUER !== undefined &&
    new URL(settings.OIDC_ISSUER).protocol === "http:";
  if (isPlainOidc && !settings.OIDC_ALLOW_PRIVATE) {
    throw new Error(
      `${PREFIX}OIDC_ISSUER must be https, except inside your own network with ${PREFIX}OIDC_ALLOW_PRIVATE.`,
    );
  }
  const allowsPlaintextEmail = plaintextRuleOf(
    settings.SMTP_URL,
    settings.SMTP_ALLOW_PLAINTEXT,
  );
  if (allowsPlaintextEmail === undefined) {
    throw new Error(
      `${PREFIX}SMTP_ALLOW_PLAINTEXT does not name the host in ${PREFIX}SMTP_URL. Remove it to send only encrypted email, or add that host to send without encryption.`,
    );
  }
  return {
    ...settings,
    allowsPlaintextEmail,
    issuer: settings.JWT_ISSUER ?? `${settings.PUBLIC_URL}${API_PATH}`,
    providers,
  };
}
