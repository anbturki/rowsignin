import { join } from "node:path";
import { z } from "zod";
import type { AppRedirect } from "../accounts/flows";
import type { SignInResult } from "../accounts/sign-in";
import { API_PATH, PROVIDER_NAMES, type ProviderId } from "../constants";
import { type AppError, refuse } from "../errors";
import { type Carried, PAGE_PATHS, Pages, withQuery } from "../pages/views";
import { formTargetsOf, withParameters } from "../security/redirects";
import { fieldsOf, redirectFields, requiredRedirectOf } from "./app-redirect";
import {
  type Context,
  codeSchema,
  emailSchema,
  passwordSchema,
  readForm,
  tokenSchema,
} from "./request";
import { asAppError, redirectTo } from "./response";
import type { Handler, Route } from "./router";
import type { Services } from "./services";

const MFA_COOKIE = "auth_mfa";
const MFA_COOKIE_SECONDS = 600;
const FLOW_COOKIE = "auth_flow";
const FLOW_COOKIE_SECONDS = 3600;
const STYLE = join(import.meta.dir, "../pages/style.css");

type Fields = Readonly<Record<string, string>>;

/** One field of a form, or a refusal the page shows. */
function fieldOf<T extends z.ZodType>(
  fields: Fields,
  name: string,
  schema: T,
): z.output<T> {
  const result = schema.safeParse(fields[name]);
  return result.success ? result.data : refuse("unprocessable");
}

const redirectSchema = z.object(redirectFields);

export class PageRoutes {
  readonly #pages: Pages;
  readonly #policy: string;

  constructor(private readonly services: Services) {
    const { settings } = services;
    const nameOf = (id: ProviderId) =>
      id === "oidc" ? settings.OIDC_NAME : PROVIDER_NAMES[id];
    this.#pages = new Pages({
      appName: settings.APP_NAME,
      minPasswordLength: settings.PASSWORD_MIN_LENGTH,
      isSignUpOpen: settings.SIGN_UP === "open",
      providers: settings.providers.map(({ id }) => ({ id, name: nameOf(id) })),
      authorizePath: `${API_PATH}/authorize`,
    });
    const targets = ["'self'", ...formTargetsOf(settings.REDIRECT_URLS)];
    this.#policy = [
      "default-src 'none'",
      "style-src 'self'",
      `form-action ${targets.join(" ")}`,
      "base-uri 'none'",
      "frame-ancestors 'none'",
    ].join("; ");
  }

  #answer(markup: string, status = 200): Response {
    return new Response(markup, {
      status,
      headers: {
        "content-type": "text/html; charset=utf-8",
        "content-security-policy": this.#policy,
        "cache-control": "no-store",
        // Not `no-referrer`, which would also blank the Origin of our own forms.
        "referrer-policy": "same-origin",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
      },
    });
  }

  errorPage(error: AppError): Response {
    const markup = this.#pages.notice("This did not work", error.message);
    return this.#answer(markup, error.status);
  }

  #redirectOf(fields: Fields): AppRedirect {
    const parsed = redirectSchema.safeParse(fields);
    if (!parsed.success) refuse("unprocessable");
    const { REDIRECT_URLS } = this.services.settings;
    return requiredRedirectOf(parsed.data, REDIRECT_URLS);
  }

  get #isSecure(): boolean {
    return this.services.settings.PUBLIC_URL.startsWith("https:");
  }

  /** Browsers take a `__Host-` cookie from this host alone, so no other subdomain can plant one. It needs https and the path `/`. */
  #cookieName(name: string): string {
    return this.#isSecure ? `__Host-${name}` : name;
  }

  #cookieOf(request: Request, name: string): string {
    const cookies = new Bun.CookieMap(request.headers.get("cookie") ?? "");
    return cookies.get(this.#cookieName(name)) ?? refuse("code_invalid");
  }

  #cookie(name: string, token: string, seconds: number): string {
    const parts = [
      `${this.#cookieName(name)}=${token}`,
      "Path=/",
      `Max-Age=${seconds}`,
      "HttpOnly",
      "SameSite=Lax",
    ];
    if (this.#isSecure) parts.push("Secure");
    return parts.join("; ");
  }

  #mfaCookie(token: string, seconds: number): string {
    return this.#cookie(MFA_COOKIE, token, seconds);
  }

  #flowCookie(flow: string, seconds: number): string {
    return this.#cookie(FLOW_COOKIE, flow, seconds);
  }

  /** The flow goes in a cookie, never in the address: a code typed here only ever finishes what this browser began, not a stranger's sign-up. */
  #askForCode(redirect: AppRedirect, flow: string): Response {
    return redirectTo(withQuery(PAGE_PATHS.code, fieldsOf(redirect)), [
      this.#flowCookie(flow, FLOW_COOKIE_SECONDS),
    ]);
  }

  /** Where a step leads: on to the app, or to the second factor first. */
  #lead(result: SignInResult, cookies: readonly string[] = []): Response {
    if (result.kind === "redirect") return redirectTo(result.url, cookies);
    if (result.kind === "tokens") refuse("internal");
    const cookie = this.#mfaCookie(result.mfaToken, MFA_COOKIE_SECONDS);
    return redirectTo(PAGE_PATHS.mfa, [...cookies, cookie]);
  }

  /** Reads a form sent from our own page, and shows the page again with what went wrong. */
  #form(
    submit: (fields: Fields, context: Context) => Promise<Response>,
    again: (fields: Fields, error: string) => string,
  ): Handler {
    return async (context) => {
      this.#checkOrigin(context.request);
      const fields = await readForm(context.request);
      try {
        return await submit(fields, context);
      } catch (cause) {
        const error = asAppError(cause);
        if (error.code === "internal") throw cause;
        const response = this.#answer(
          again(fields, error.message),
          error.status,
        );
        const { retryAfterSeconds } = error;
        if (retryAfterSeconds !== undefined) {
          response.headers.set("retry-after", String(retryAfterSeconds));
        }
        return response;
      }
    };
  }

  #checkOrigin(request: Request): void {
    const origin = request.headers.get("origin");
    if (origin !== this.services.settings.PUBLIC_URL) {
      refuse("origin_not_allowed");
    }
  }

  /** The app that asked, checked again on every page since the address bar carries it. */
  #carried(fields: Fields): Carried {
    return fieldsOf(this.#redirectOf(fields));
  }

  #view(render: (fields: Fields) => string): Handler {
    return ({ url }) =>
      this.#answer(render(Object.fromEntries(url.searchParams)));
  }

  #signInRoutes(): Route[] {
    const { signIn } = this.services;
    const again = (fields: Fields, error: string) =>
      this.#pages.signIn({
        carried: this.#carried(fields),
        email: fields.email,
        error,
      });
    const password = this.#form(async (fields, context) => {
      const redirect = this.#redirectOf(fields);
      const email = fieldOf(fields, "email", emailSchema);
      const given = passwordSchema.safeParse(fields.password);
      if (!given.success) refuse("credentials_invalid");
      return this.#lead(
        await signIn.password(email, given.data, redirect, context),
      );
    }, again);
    const emailCode = this.#form(async (fields, context) => {
      const redirect = this.#redirectOf(fields);
      const email = fieldOf(fields, "email", emailSchema);
      const flow = await signIn.emailSignIn(email, redirect, context);
      return this.#askForCode(redirect, flow);
    }, again);
    return [
      {
        method: "GET",
        path: PAGE_PATHS.signIn,
        handler: this.#view((fields) =>
          this.#pages.signIn({ carried: this.#carried(fields) }),
        ),
      },
      { method: "POST", path: PAGE_PATHS.signIn, handler: password },
      { method: "POST", path: PAGE_PATHS.email, handler: emailCode },
    ];
  }

  #signUpRoutes(): Route[] {
    const { signIn } = this.services;
    const submit = this.#form(
      async (fields, context) => {
        const redirect = this.#redirectOf(fields);
        const email = fieldOf(fields, "email", emailSchema);
        const given = passwordSchema.safeParse(fields.password);
        if (!given.success) refuse("password_too_weak");
        const flow = await signIn.signUp(
          { email, password: given.data, name: "", redirect },
          context,
        );
        return this.#askForCode(redirect, flow);
      },
      (fields, error) =>
        this.#pages.signUp({
          carried: this.#carried(fields),
          email: fields.email,
          error,
        }),
    );
    return [
      {
        method: "GET",
        path: PAGE_PATHS.signUp,
        handler: this.#view((fields) =>
          this.#pages.signUp({ carried: this.#carried(fields) }),
        ),
      },
      { method: "POST", path: PAGE_PATHS.signUp, handler: submit },
    ];
  }

  #codeRoutes(): Route[] {
    const { signIn } = this.services;
    const submit = this.#form(
      async (fields, context) => {
        const flow = this.#cookieOf(context.request, FLOW_COOKIE);
        const code = fieldOf(fields, "code", codeSchema);
        const result = await signIn.code(flow, code, context);
        return this.#lead(result, [this.#flowCookie("", 0)]);
      },
      (fields, error) =>
        this.#pages.code({ carried: this.#carried(fields), error }),
    );
    return [
      {
        method: "GET",
        path: PAGE_PATHS.code,
        handler: this.#view((fields) =>
          this.#pages.code({ carried: this.#carried(fields) }),
        ),
      },
      { method: "POST", path: PAGE_PATHS.code, handler: submit },
    ];
  }

  #mfaRoutes(): Route[] {
    const submit = this.#form(
      async (fields, context) => {
        const token = this.#cookieOf(context.request, MFA_COOKIE);
        const code = fieldOf(fields, "code", codeSchema);
        const result = await this.services.signIn.mfa(token, code, context);
        return this.#lead(result, [this.#mfaCookie("", 0)]);
      },
      (_fields, error) => this.#pages.mfa(error),
    );
    return [
      {
        method: "GET",
        path: PAGE_PATHS.mfa,
        handler: () => this.#answer(this.#pages.mfa()),
      },
      { method: "POST", path: PAGE_PATHS.mfa, handler: submit },
    ];
  }

  #passwordRoutes(): Route[] {
    const { signIn } = this.services;
    const forgot = this.#form(
      async (fields, context) => {
        const redirect = this.#redirectOf(fields);
        const email = fieldOf(fields, "email", emailSchema);
        await signIn.forgotPassword(email, redirect, context);
        return this.#answer(
          this.#pages.notice(
            "Check your email",
            "If this address has an account, a link to choose a new password is on its way.",
          ),
        );
      },
      (fields, error) =>
        this.#pages.forgot({
          carried: this.#carried(fields),
          email: fields.email,
          error,
        }),
    );
    const reset = this.#form(
      async (fields) => {
        const token = fieldOf(fields, "token", tokenSchema);
        const given = passwordSchema.safeParse(fields.password);
        if (!given.success) refuse("password_too_weak");
        const { payload } = await signIn.resetByLink(token, given.data);
        const link = payload.redirect && {
          label: "Sign in",
          url: withQuery(PAGE_PATHS.signIn, fieldsOf(payload.redirect)),
        };
        return this.#answer(
          this.#pages.notice(
            "Password changed",
            "Sign in with your new password.",
            link,
          ),
        );
      },
      (fields, error) =>
        this.#pages.reset({ carried: { token: fields.token ?? "" }, error }),
    );
    return [
      {
        method: "GET",
        path: PAGE_PATHS.forgot,
        handler: this.#view((fields) =>
          this.#pages.forgot({ carried: this.#carried(fields) }),
        ),
      },
      { method: "POST", path: PAGE_PATHS.forgot, handler: forgot },
      {
        method: "GET",
        path: PAGE_PATHS.reset,
        handler: async ({ url }) => {
          const token = url.searchParams.get("token") ?? "";
          if (!(await signIn.isResetLink(token))) refuse("link_invalid");
          return this.#answer(this.#pages.reset({ carried: { token } }));
        },
      },
      { method: "POST", path: PAGE_PATHS.reset, handler: reset },
    ];
  }

  #confirmRoutes(): Route[] {
    const { signIn } = this.services;
    const pageOf = async (token: string, error?: string) => {
      const kind = await signIn.linkKind(token);
      if (kind === undefined) refuse("link_invalid");
      return this.#answer(
        this.#pages.confirm(token, kind === "sign_up", error),
        error === undefined ? 200 : 401,
      );
    };
    return [
      {
        method: "GET",
        path: PAGE_PATHS.confirm,
        handler: ({ url }) => pageOf(url.searchParams.get("token") ?? ""),
      },
      {
        method: "POST",
        path: PAGE_PATHS.confirm,
        handler: async (context) => {
          this.#checkOrigin(context.request);
          const { token = "", password } = await readForm(context.request);
          if (!(await signIn.provesLink(token, password))) {
            return pageOf(token, "This is not the password you chose.");
          }
          const result = await signIn.link(token, context);
          if (result !== undefined) return this.#lead(result);
          return this.#answer(
            this.#pages.notice(
              "Email confirmed",
              "Your account is ready. You can go back and sign in.",
            ),
          );
        },
      },
    ];
  }

  #callback(): Route {
    const { providers, signIn } = this.services;
    return {
      method: "GET",
      path: `${API_PATH}/callback/:provider`,
      handler: async (context) => {
        const id = context.params.provider ?? "";
        const answer = await providers.finish(id, context.request);
        const { redirect, cookies } = answer;
        if (redirect === undefined) refuse("provider_failed");
        const failed = (error: AppError) =>
          redirectTo(
            withParameters(redirect.to, {
              error: error.code,
              state: redirect.state,
            }),
            cookies,
          );
        if (answer.error !== undefined) return failed(answer.error);
        try {
          return this.#lead(
            await signIn.provider(answer.user, redirect, context),
            cookies,
          );
        } catch (cause) {
          const error = asAppError(cause);
          if (error.code === "internal") throw cause;
          return failed(error);
        }
      },
    };
  }

  routes(): Route[] {
    return [
      ...this.#signInRoutes(),
      ...this.#signUpRoutes(),
      ...this.#codeRoutes(),
      ...this.#mfaRoutes(),
      ...this.#passwordRoutes(),
      ...this.#confirmRoutes(),
      this.#callback(),
      {
        method: "GET",
        path: PAGE_PATHS.style,
        handler: () =>
          new Response(Bun.file(STYLE), {
            headers: {
              "content-type": "text/css; charset=utf-8",
              "cache-control": "public, max-age=3600",
              "x-content-type-options": "nosniff",
            },
          }),
      },
    ];
  }
}
