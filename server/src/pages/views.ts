import type { ProviderId } from "../constants";
import { PAGES_PATH } from "../constants";
import { type Html, type HtmlValue, html } from "./html";

export const PAGE_PATHS = {
  signIn: `${PAGES_PATH}/sign-in`,
  email: `${PAGES_PATH}/email`,
  signUp: `${PAGES_PATH}/sign-up`,
  code: `${PAGES_PATH}/code`,
  mfa: `${PAGES_PATH}/mfa`,
  forgot: `${PAGES_PATH}/forgot`,
  reset: `${PAGES_PATH}/reset`,
  confirm: `${PAGES_PATH}/confirm`,
  style: `${PAGES_PATH}/style.css`,
} as const;

/** What a page passes on: which app asked, kept in the address and in hidden fields. */
export type Carried = Readonly<Record<string, string>>;

export interface PageOptions {
  readonly appName: string;
  readonly minPasswordLength: number;
  readonly isSignUpOpen: boolean;
  readonly providers: readonly {
    readonly id: ProviderId;
    readonly name: string;
  }[];
  readonly authorizePath: string;
}

interface FormState {
  readonly carried: Carried;
  readonly email?: string;
  readonly error?: string;
}

export const withQuery = (path: string, carried: Carried) =>
  `${path}?${new URLSearchParams(carried)}`;

function hidden(carried: Carried): Html[] {
  return Object.entries(carried).map(
    ([name, value]) =>
      html`<input type="hidden" name="${name}" value="${value}">`,
  );
}

function alertOf(error: string | undefined): HtmlValue {
  return error && html`<p class="alert" role="alert">${error}</p>`;
}

const emailField = (email = "") =>
  html`<label>Email
<input type="email" name="email" value="${email}" autocomplete="username" placeholder="you@example.com" maxlength="254" required></label>`;

export class Pages {
  constructor(private readonly options: PageOptions) {}

  #page(title: string, body: HtmlValue): string {
    return html`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>${title}</title>
<link rel="stylesheet" href="${PAGE_PATHS.style}">
</head>
<body>
<main>
<h1>${title}</h1>
${body}
</main>
</body>
</html>
`.markup;
  }

  #newPasswordField(): Html {
    const length = String(this.options.minPasswordLength);
    return html`<label>Password
<input type="password" name="password" autocomplete="new-password" placeholder="At least ${length} characters" minlength="${length}" maxlength="128" required></label>`;
  }

  #providerLinks(carried: Carried): HtmlValue {
    const { providers, authorizePath } = this.options;
    if (!providers.length) return undefined;
    const links = providers.map(({ id, name }) => {
      const url = withQuery(authorizePath, { ...carried, provider: id });
      return html`<a class="button quiet" href="${url}">Continue with ${name}</a>`;
    });
    return html`<p class="or">or</p>
<div class="stack">${links}</div>`;
  }

  signIn({ carried, email, error }: FormState): string {
    const { appName, isSignUpOpen } = this.options;
    const signUp =
      isSignUpOpen &&
      html`<a href="${withQuery(PAGE_PATHS.signUp, carried)}">Create account</a>`;
    return this.#page(
      `Sign in to ${appName}`,
      html`${alertOf(error)}
<form method="post" action="${PAGE_PATHS.signIn}">
${hidden(carried)}
${emailField(email)}
<label>Password
<input type="password" name="password" autocomplete="current-password" placeholder="Your password" maxlength="128"></label>
<button>Sign in</button>
<button class="quiet" formaction="${PAGE_PATHS.email}">Email me a code</button>
</form>
${this.#providerLinks(carried)}
<p class="links"><a href="${withQuery(PAGE_PATHS.forgot, carried)}">Forgot password</a>${signUp || undefined}</p>`,
    );
  }

  signUp({ carried, email, error }: FormState): string {
    return this.#page(
      `Create your ${this.options.appName} account`,
      html`${alertOf(error)}
<form method="post" action="${PAGE_PATHS.signUp}">
${hidden(carried)}
${emailField(email)}
${this.#newPasswordField()}
<button>Create account</button>
</form>
${this.#providerLinks(carried)}
<p class="links"><a href="${withQuery(PAGE_PATHS.signIn, carried)}">Sign in instead</a></p>`,
    );
  }

  code({ carried, error }: FormState): string {
    return this.#page(
      "Check your email",
      html`${alertOf(error)}
<p>Enter the code from the email, or open its link. It can take a minute to arrive.</p>
<form method="post" action="${PAGE_PATHS.code}">
${hidden(carried)}
<label>Code
<input class="code" name="code" inputmode="numeric" autocomplete="one-time-code" placeholder="12345678" maxlength="10" required></label>
<button>Continue</button>
</form>
<p class="links"><a href="${withQuery(PAGE_PATHS.signIn, carried)}">Start again</a></p>`,
    );
  }

  mfa(error?: string): string {
    return this.#page(
      "Two-step sign-in",
      html`${alertOf(error)}
<p>Enter the code from your authenticator app, or a recovery code.</p>
<form method="post" action="${PAGE_PATHS.mfa}">
<label>Code
<input class="code" name="code" autocomplete="one-time-code" placeholder="123456" maxlength="40" required></label>
<button>Continue</button>
</form>`,
    );
  }

  forgot({ carried, email, error }: FormState): string {
    return this.#page(
      "Reset your password",
      html`${alertOf(error)}
<form method="post" action="${PAGE_PATHS.forgot}">
${hidden(carried)}
${emailField(email)}
<button>Email me a link</button>
</form>
<p class="links"><a href="${withQuery(PAGE_PATHS.signIn, carried)}">Back to sign in</a></p>`,
    );
  }

  reset({ carried, error }: FormState): string {
    return this.#page(
      "Choose a new password",
      html`${alertOf(error)}
<form method="post" action="${PAGE_PATHS.reset}">
${hidden(carried)}
${this.#newPasswordField()}
<button>Save password</button>
</form>`,
    );
  }

  /** A sign-up asks for its password, so that nobody confirms an account a stranger made with their address. */
  confirm(token: string, isSignUp: boolean, error?: string): string {
    const { appName } = this.options;
    const title = isSignUp ? "Confirm your email" : `Sign in to ${appName}`;
    const password =
      isSignUp &&
      html`<label>Password
<input type="password" name="password" autocomplete="current-password" placeholder="The password you chose" maxlength="128" required></label>`;
    return this.#page(
      title,
      html`${alertOf(error)}
<form method="post" action="${PAGE_PATHS.confirm}">
${hidden({ token })}
${password || undefined}
<button>${isSignUp ? "Confirm" : "Sign in"}</button>
</form>`,
    );
  }

  notice(title: string, text: string, link?: { label: string; url: string }) {
    const button =
      link && html`<a class="button" href="${link.url}">${link.label}</a>`;
    return this.#page(title, html`<p>${text}</p>${button}`);
  }
}
