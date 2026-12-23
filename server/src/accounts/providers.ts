import { AsyncLocalStorage } from "node:async_hooks";
import { type BetterAuthOptions, betterAuth } from "better-auth";
import { createAuthMiddleware } from "better-auth/api";
import { genericOAuth } from "better-auth/plugins";
import type { Dialect } from "kysely";
import { API_PATH, PROVIDER_NAMES, type ProviderId } from "../constants";
import type { Database } from "../database/database";
import { engineTablesOf } from "../database/engine-tables";
import type { Mailer } from "../email/mailer";
import type { Messages } from "../email/messages";
import { AppError, type ErrorCode, refuse } from "../errors";
import type { Logger } from "../logger";
import type { ProviderSettings, Settings } from "../settings";
import type { AppRedirect, Flows } from "./flows";
import type { Users } from "./users";

const CALLBACK_PATH = "/callback/:id";
const DONE_PATH = "/provider-done";
const FLOW_PARAMETER = "flow";
const ERROR_PARAMETER = "error";
const DISCOVERY_PATH = "/.well-known/openid-configuration";
const STATE_COOKIE = /(^|[-.])(state|oauth_state)[^=]*=/;

/** Better Auth's names for refusals a person can act on. Any other is `provider_failed`. */
const REFUSALS: Readonly<Record<string, ErrorCode>> = {
  provider_email_unverified: "provider_email_unverified",
  email_not_found: "provider_email_unverified",
  account_not_linked: "provider_email_unverified",
  email_not_allowed: "email_not_allowed",
  signup_disabled: "sign_up_closed",
};

const NO_PROVIDER_TOKENS = {
  accessToken: null,
  refreshToken: null,
  idToken: null,
  accessTokenExpiresAt: null,
  refreshTokenExpiresAt: null,
} as const;

export interface ProvidersOptions {
  readonly settings: Settings;
  readonly dialect: Dialect;
  readonly database: Database;
  readonly engineSecret: string;
  readonly flows: Flows;
  readonly users: Users;
  readonly mailer: Mailer;
  readonly messages: Messages;
  readonly logger: Logger;
  readonly isDisposable: (email: string) => boolean;
}

interface Finished {
  isLinked?: boolean;
  session?: { readonly id: string; readonly userId: string };
}

function builtInOf(provider: ProviderSettings, settings: Settings) {
  const shared = {
    clientId: provider.clientId,
    clientSecret: provider.clientSecret,
    disableSignUp: settings.SIGN_UP === "closed",
    disableIdTokenSignIn: true,
  };
  if (provider.id === "microsoft") {
    const tenantId = settings.MICROSOFT_TENANT_ID;
    return { ...shared, tenantId, disableProfilePhoto: true };
  }
  if (provider.id === "gitlab") {
    return {
      ...shared,
      issuer: settings.GITLAB_ISSUER,
      // GitLab's user API has no `email_verified`, and changes `email` only once the new one is confirmed.
      mapProfileToUser: (profile: { confirmed_at?: string | null }) => ({
        emailVerified: Boolean(profile.confirmed_at),
      }),
    };
  }
  return shared;
}

function genericOf(provider: ProviderSettings, settings: Settings) {
  const issuer = (settings.OIDC_ISSUER ?? "").replace(/\/+$/, "");
  return genericOAuth({
    config: [
      {
        providerId: provider.id,
        clientId: provider.clientId,
        clientSecret: provider.clientSecret,
        discoveryUrl: `${issuer}${DISCOVERY_PATH}`,
        requireIdTokenVerification: true,
        disableSignUp: settings.SIGN_UP === "closed",
        scopes: ["openid", "email", "profile"],
        pkce: true,
      },
    ],
  });
}

/** An account is made or joined only on an address the provider has verified. */
const ACCOUNT_RULES = {
  modelName: "accounts",
  updateAccountOnSignIn: false,
  accountLinking: {
    enabled: true,
    trustedProviders: [],
    requireLocalEmailVerified: true,
    allowDifferentEmails: false,
  },
} satisfies BetterAuthOptions["account"];

type UserInfoCheck = NonNullable<
  NonNullable<BetterAuthOptions["user"]>["validateUserInfo"]
>;

function refusalOf(
  { user, source }: Parameters<UserInfoCheck>[0],
  isDisposable: (email: string) => boolean,
) {
  if (source.action === "sign-in") return;
  if (!user.emailVerified) return { error: "provider_email_unverified" };
  const isNew = source.action === "create-user";
  if (isNew && isDisposable(user.email ?? "")) {
    return { error: "email_not_allowed" };
  }
}

/** Better Auth runs the OAuth exchange: state, PKCE, nonce, ID token checks, and which user a provider account belongs to. Only its callback is reachable. */
function createEngine(
  options: ProvidersOptions,
  finished: AsyncLocalStorage<Finished>,
) {
  const { settings, logger } = options;
  const tables = engineTablesOf(options.dialect);
  const builtIn = settings.providers.filter(({ id }) => id !== "oidc");
  const generic = settings.providers.filter(({ id }) => id === "oidc");
  return betterAuth({
    ...tables,
    baseURL: settings.PUBLIC_URL,
    basePath: API_PATH,
    secret: options.engineSecret,
    telemetry: { enabled: false },
    rateLimit: { enabled: false },
    logger: {
      level: "warn",
      log: (level, message) =>
        logger[level]({ source: "better-auth" }, String(message)),
    },
    advanced: {
      ...tables.advanced,
      cookiePrefix: "auth",
      useSecureCookies: settings.PUBLIC_URL.startsWith("https:"),
      disableOriginCheck: false,
      disableCSRFCheck: false,
    },
    account: ACCOUNT_RULES,
    user: {
      ...tables.user,
      validateUserInfo: (info) => {
        const refusal = refusalOf(info, options.isDisposable);
        const store = finished.getStore();
        if (store && !refusal && info.source.action === "link-account") {
          store.isLinked = true;
        }
        return refusal;
      },
    },
    databaseHooks: {
      account: {
        create: { before: async () => ({ data: NO_PROVIDER_TOKENS }) },
      },
    },
    socialProviders: Object.fromEntries(
      builtIn.map((provider) => [provider.id, builtInOf(provider, settings)]),
    ),
    plugins: [
      ...tables.plugins,
      ...generic.map((provider) => genericOf(provider, settings)),
    ],
    hooks: {
      after: createAuthMiddleware(async (context) => {
        const store = finished.getStore();
        if (context.path !== CALLBACK_PATH || store === undefined) return;
        store.session = context.context.newSession?.session;
      }),
    },
  });
}

function stateCookiesOf(response: Response): string[] {
  return response.headers
    .getSetCookie()
    .filter((cookie) => STATE_COOKIE.test(cookie.split(";")[0] ?? ""));
}

export class Providers {
  readonly #finished = new AsyncLocalStorage<Finished>();
  readonly #engine;

  constructor(private readonly options: ProvidersOptions) {
    this.#engine = createEngine(options, this.#finished);
  }

  #require(id: string): ProviderId {
    const found = this.options.settings.providers.find((one) => one.id === id);
    return found?.id ?? refuse("provider_not_found");
  }

  #nameOf(id: string): string {
    const provider = this.#require(id);
    const { OIDC_NAME } = this.options.settings;
    return provider === "oidc" ? OIDC_NAME : PROVIDER_NAMES[provider];
  }

  /** Sends the person to the provider. The cookie ties the answer to this browser. */
  async start(id: string, redirect: AppRedirect, request: Request) {
    const provider = this.#require(id);
    const token = await this.options.flows.start({
      kind: "provider",
      payload: { redirect },
    });
    const done = `${this.options.settings.PUBLIC_URL}${API_PATH}${DONE_PATH}?${FLOW_PARAMETER}=${token}`;
    const answer = await this.#engine.api
      .signInSocial({
        body: { provider, callbackURL: done, errorCallbackURL: done },
        headers: request.headers,
        returnHeaders: true,
      })
      .catch((cause) => refuse("provider_failed", { cause }));
    const url = answer.response.url ?? refuse("provider_failed");
    return { url, cookies: answer.headers.getSetCookie() };
  }

  /** The provider's answer. The engine's own session and cookies are dropped: this server starts its session later, once every factor is proved. */
  async finish(id: string, request: Request) {
    this.#require(id);
    const finished: Finished = {};
    const response = await this.#finished.run(finished, () =>
      this.#engine.handler(request),
    );
    const cookies = stateCookiesOf(response);
    const location = response.headers.get("location") ?? "";
    const parameters = URL.canParse(location)
      ? new URL(location).searchParams
      : new URLSearchParams();
    const redirect = await this.#redirectOf(parameters.get(FLOW_PARAMETER));
    if (finished.session === undefined) {
      const reason = parameters.get(ERROR_PARAMETER) ?? "";
      this.options.logger.info({ provider: id }, "provider sign-in refused");
      const error = new AppError(REFUSALS[reason] ?? "provider_failed");
      return { redirect, error, cookies };
    }
    const { id: sessionId, userId } = finished.session;
    await this.options.database
      .deleteFrom("sessions")
      .where("id", "=", sessionId)
      .execute();
    const user = await this.options.users.byId(userId);
    if (user === undefined) refuse("provider_failed");
    if (finished.isLinked) {
      const { mailer, messages } = this.options;
      mailer.send(messages.providerLinked(user.email, this.#nameOf(id)));
    }
    return { redirect, user, cookies };
  }

  async #redirectOf(token: string | null): Promise<AppRedirect | undefined> {
    const { flows } = this.options;
    const flow =
      token === null ? undefined : await flows.spend(["provider"], token);
    return flow?.payload.redirect;
  }
}
