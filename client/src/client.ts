import { challengeOf, randomToken } from "./pkce.js";
import { createSend, type Fetch, type Send, SignInError } from "./request.js";
import {
  memoryStorage,
  SessionKeeper,
  sessionOf,
  type TokenAnswer,
} from "./session-keeper.js";
import type {
  Session,
  SessionStorage,
  SignInResult,
  SignOutScope,
  TotpEnrolment,
  User,
} from "./types.js";

export interface SignInClientOptions {
  /** The server's public address, such as `https://auth.example.com`. */
  readonly url: string;
  /** Default: memory, which a page reload empties. */
  readonly storage?: SessionStorage;
  readonly fetch?: Fetch;
}

/** Where an app sends someone, and gets them back. */
export interface RedirectOptions {
  /** One of the server's `AUTH_REDIRECT_URLS`, written the same way. */
  readonly redirectTo: string;
}

type StepAnswer = TokenAnswer | { readonly mfa_token: string };

const SESSION_KEY = "rowsignin.session";
const PENDING_KEY = "rowsignin.pending";

export class SignInClient {
  readonly #url: string;
  readonly #send: Send;
  readonly #storage: SessionStorage;
  readonly #keeper: SessionKeeper;

  constructor(options: SignInClientOptions) {
    this.#url = options.url.replace(/\/+$/, "");
    this.#send = createSend(options.url, options.fetch);
    this.#storage = options.storage ?? memoryStorage();
    this.#keeper = new SessionKeeper(this.#send, this.#storage, SESSION_KEY);
  }

  async #pending(redirectTo: string): Promise<Record<string, string>> {
    const verifier = randomToken();
    const state = randomToken();
    await this.#storage.setItem(
      PENDING_KEY,
      JSON.stringify({ verifier, state }),
    );
    return {
      redirect_to: redirectTo,
      code_challenge: await challengeOf(verifier),
      state,
    };
  }

  /** The address of the server's own sign-in page. Open it, then call `finishRedirect` on the page it returns to. */
  async pageUrl(
    options: RedirectOptions & { readonly page?: "sign-in" | "sign-up" },
  ): Promise<string> {
    const { page = "sign-in", redirectTo } = options;
    const query = new URLSearchParams(await this.#pending(redirectTo));
    return `${this.#url}/auth/${page}?${query}`;
  }

  /** The address that starts a sign-in with a provider, such as `google`. */
  async providerUrl(
    options: RedirectOptions & { readonly provider: string },
  ): Promise<string> {
    const fields = await this.#pending(options.redirectTo);
    const query = new URLSearchParams({
      ...fields,
      provider: options.provider,
    });
    return `${this.#url}/auth/v1/authorize?${query}`;
  }

  /** Reads the address the person came back on. `undefined` when it is not an answer to a sign-in. */
  async finishRedirect(address: string): Promise<Session | undefined> {
    const query = new URL(address).searchParams;
    const code = query.get("code");
    const refusal = query.get("error");
    const text = await this.#storage.getItem(PENDING_KEY);
    if (text === null || (code === null && refusal === null)) return undefined;
    const pending = JSON.parse(text) as { verifier: string; state: string };
    if (query.get("state") !== pending.state) return undefined;
    await this.#storage.removeItem(PENDING_KEY);
    if (code === null) {
      const message = `The sign-in was refused: ${refusal}.`;
      throw new SignInError("provider_failed", message, 0);
    }
    const answer = await this.#send<TokenAnswer>({
      method: "POST",
      path: "/token",
      body: {
        grant_type: "authorization_code",
        code,
        code_verifier: pending.verifier,
      },
    });
    return this.#keeper.keep(sessionOf(answer));
  }

  async #step(path: string, body: unknown): Promise<SignInResult> {
    const answer = await this.#send<StepAnswer>({ method: "POST", path, body });
    if ("mfa_token" in answer) return { mfa: { mfaToken: answer.mfa_token } };
    return { session: await this.#keeper.keep(sessionOf(answer)) };
  }

  async #emailed(path: string, body: unknown): Promise<{ flow: string }> {
    return this.#send({ method: "POST", path, body });
  }

  /** Sends a confirmation email. The answer is the same for an address that already has an account. */
  signUp(request: {
    readonly email: string;
    readonly password: string;
    readonly name?: string;
  }): Promise<{ flow: string }> {
    return this.#emailed("/sign-up", request);
  }

  signInWithPassword(email: string, password: string): Promise<SignInResult> {
    return this.#step("/sign-in/password", { email, password });
  }

  /** Emails a code. Pass the flow and the code to `verifyCode`. */
  sendCode(email: string): Promise<{ flow: string }> {
    return this.#emailed("/sign-in/email", { email });
  }

  /** The code from a sign-up or sign-in email. */
  verifyCode(flow: string, code: string): Promise<SignInResult> {
    return this.#step("/sign-in/code", { flow, code });
  }

  /** A code from the authenticator app, or a recovery code. */
  verifyMfa(mfaToken: string, code: string): Promise<SignInResult> {
    return this.#step("/sign-in/mfa", { mfa_token: mfaToken, code });
  }

  forgotPassword(email: string): Promise<{ flow: string }> {
    return this.#emailed("/password/forgot", { email });
  }

  resetPassword(request: {
    readonly flow: string;
    readonly code: string;
    readonly password: string;
  }): Promise<void> {
    return this.#send({
      method: "POST",
      path: "/password/reset",
      body: request,
    });
  }

  /** For your API's `Authorization: Bearer` header. `undefined` when nobody is signed in. */
  async accessToken(): Promise<string | undefined> {
    return (await this.#keeper.live())?.accessToken;
  }

  session(): Promise<Session | undefined> {
    return this.#keeper.live();
  }

  async #asUser<Answer>(call: {
    readonly method?: "GET" | "POST" | "PATCH";
    readonly path: string;
    readonly body?: unknown;
  }): Promise<Answer> {
    const bearer = await this.accessToken();
    if (bearer === undefined) {
      throw new SignInError("unauthorized", "Sign in first.", 401);
    }
    return this.#send<Answer>({ ...call, bearer });
  }

  user(): Promise<User> {
    return this.#asUser({ path: "/user" });
  }

  updateUser(change: {
    readonly name?: string;
    readonly user_metadata?: Readonly<Record<string, unknown>>;
  }): Promise<User> {
    return this.#asUser({ method: "PATCH", path: "/user", body: change });
  }

  changePassword(request: {
    readonly password: string;
    readonly currentPassword?: string;
  }): Promise<void> {
    const { password, currentPassword } = request;
    return this.#asUser({
      method: "POST",
      path: "/user/password",
      body: { password, current_password: currentPassword },
    });
  }

  enrolTotp(): Promise<TotpEnrolment> {
    return this.#asUser({ method: "POST", path: "/user/mfa/totp" });
  }

  /** Turns two-step sign-in on. Show the recovery codes once: the server keeps only hashes. */
  async confirmTotp(code: string): Promise<{ recoveryCodes: string[] }> {
    const answer = await this.#asUser<{
      readonly recovery_codes: string[];
      readonly access_token: string;
    }>({ method: "POST", path: "/user/mfa/totp/confirm", body: { code } });
    const session = await this.#keeper.read();
    if (session !== undefined) {
      const accessToken = answer.access_token;
      await this.#keeper.keep({ ...session, accessToken });
    }
    return { recoveryCodes: answer.recovery_codes };
  }

  removeTotp(code: string): Promise<void> {
    const path = "/user/mfa/totp/remove";
    return this.#asUser({ method: "POST", path, body: { code } });
  }

  async renewRecoveryCodes(code: string): Promise<{ recoveryCodes: string[] }> {
    const path = "/user/mfa/recovery-codes";
    const answer = await this.#asUser<{ readonly recovery_codes: string[] }>({
      method: "POST",
      path,
      body: { code },
    });
    return { recoveryCodes: answer.recovery_codes };
  }

  /** The session leaves this device even when the server cannot be told. */
  async signOut(scope: SignOutScope = "session"): Promise<void> {
    try {
      await this.#asUser({
        method: "POST",
        path: "/sign-out",
        body: { scope },
      });
    } catch (error) {
      const isOver = error instanceof SignInError && error.status === 401;
      if (!isOver) throw error;
    } finally {
      if (scope !== "others") await this.#keeper.forget();
    }
  }
}
