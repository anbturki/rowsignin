import type { AuthMethod } from "../constants";
import type { Mailer } from "../email/mailer";
import type { MessageLinks, Messages } from "../email/messages";
import { refuse } from "../errors";
import type { Logger } from "../logger";
import type { Passwords } from "../security/passwords";
import type { RateLimits } from "../security/rate-limits";
import { withParameters } from "../security/redirects";
import { hashOf, isEqual } from "../security/secrets";
import type { Caller, Sessions, Tokens, User } from "../tokens/sessions";
import type { AppRedirect, Flow, FlowKind, Flows } from "./flows";
import type { Mfa } from "./mfa";
import type { Users } from "./users";

/** Where a sign-in stands after a step. */
export type SignInResult =
  | { readonly kind: "tokens"; readonly tokens: Tokens }
  | { readonly kind: "mfa"; readonly mfaToken: string }
  | { readonly kind: "redirect"; readonly url: string };

export interface SignInOptions {
  readonly users: Users;
  readonly flows: Flows;
  readonly sessions: Sessions;
  readonly mfa: Mfa;
  readonly passwords: Passwords;
  readonly limits: RateLimits;
  readonly mailer: Mailer;
  readonly messages: Messages;
  readonly logger: Logger;
  readonly links: {
    readonly confirm: (token: string) => string;
    readonly reset: (token: string) => string;
  };
  readonly isSignUpOpen: boolean;
  readonly isDisposable: (email: string) => boolean;
}

const EMAILED_SIGN_INS = ["sign_up", "email_sign_in"] as const;

/** RFC 7636 section 4.6, with the S256 method only. */
const matchesChallenge = (verifier: string, challenge: string) =>
  isEqual(hashOf(verifier), challenge);

/** Every way in. All of them end in `#complete`, so none can skip the second factor. */
export class SignIn {
  constructor(private readonly options: SignInOptions) {}

  /** Answers the same, and does the same work, for a taken address, whose owner is told by email instead. */
  async signUp(
    request: {
      readonly email: string;
      readonly name: string;
      readonly password: string;
      readonly redirect?: AppRedirect;
    },
    caller: Caller,
  ): Promise<string> {
    const { email, name, password, redirect } = request;
    const { users, passwords, limits, messages } = this.options;
    if (!this.options.isSignUpOpen) refuse("sign_up_closed");
    if (this.options.isDisposable(email)) refuse("email_not_allowed");
    passwords.check(password, email);
    await limits.takeEmail(caller.address, email);
    const passwordHash = await passwords.hash(password);
    const isTaken = (await users.byEmail(email)) !== undefined;
    const payload = { name, passwordHash, redirect };
    const { flows, links } = this.options;
    const flow = await flows.startEmailed({ kind: "sign_up", email, payload });
    const confirmation = messages.signUp({
      to: email,
      code: flow.code,
      url: links.confirm(flow.token),
    });
    this.options.mailer.send(
      isTaken ? messages.alreadyRegistered(email) : confirmation,
    );
    return flow.handle;
  }

  /** The link is sent only with a redirect, since without one there is no app to hand the sign-in to. */
  async emailSignIn(
    email: string,
    redirect: AppRedirect | undefined,
    caller: Caller,
  ): Promise<string> {
    const { flows, users, messages, links, mailer } = this.options;
    await this.options.limits.takeEmail(caller.address, email);
    const isKnown = (await users.byEmail(email)) !== undefined;
    const flow = await flows.startEmailed({
      kind: "email_sign_in",
      email,
      payload: { redirect },
    });
    const url = redirect && links.confirm(flow.token);
    if (isKnown || this.#mayJoin(email)) {
      mailer.send(messages.signIn({ to: email, code: flow.code, url }));
    }
    return flow.handle;
  }

  #mayJoin(email: string): boolean {
    return this.options.isSignUpOpen && !this.options.isDisposable(email);
  }

  async password(
    email: string,
    password: string,
    redirect: AppRedirect | undefined,
    caller: Caller,
  ): Promise<SignInResult> {
    const { users, passwords, limits, logger } = this.options;
    await limits.takePassword(caller.address, email);
    const user = await users.byEmail(email);
    const hash = await users.passwordHashOf(user?.id);
    const isRight = await passwords.verify(password, hash);
    if (user === undefined || !isRight) {
      logger.info(
        { userId: user?.id, address: caller.address },
        "wrong password",
      );
      refuse("credentials_invalid");
    }
    const result = await this.#complete(user, ["password"], redirect, caller);
    // A reset that finished meanwhile did not see what was just started.
    if ((await users.passwordHashOf(user.id)) !== hash) {
      refuse("credentials_invalid");
    }
    return result;
  }

  /** The code from a sign-up or sign-in email, typed where the email was asked for. */
  async code(
    handle: string,
    code: string,
    caller: Caller,
  ): Promise<SignInResult> {
    const flow = await this.options.flows.spendCode(
      EMAILED_SIGN_INS,
      handle,
      code,
    );
    return this.#emailed(flow ?? refuse("code_invalid"), caller);
  }

  /** What an emailed link would do, without doing it: mail scanners open links too. */
  async linkKind(token: string): Promise<FlowKind | undefined> {
    const flow = await this.options.flows.peek(EMAILED_SIGN_INS, token);
    return flow?.kind;
  }

  /** Whether the person who opened a link may confirm it. For a sign-up they must know its password, in a few tries. */
  async provesLink(token: string, password = ""): Promise<boolean> {
    if ((await this.linkKind(token)) !== "sign_up") return true;
    const flow = await this.options.flows.attempt("sign_up", token);
    if (flow === undefined) refuse("link_invalid");
    return this.isPassword(password, flow.payload.passwordHash);
  }

  /** `undefined` for a confirmed sign-up that no app is waiting for. */
  async link(token: string, caller: Caller): Promise<SignInResult | undefined> {
    const flow = await this.options.flows.spend(EMAILED_SIGN_INS, token);
    if (flow === undefined) refuse("link_invalid");
    if (flow.payload.redirect !== undefined) return this.#emailed(flow, caller);
    await this.#confirmed(flow);
    return undefined;
  }

  async #emailed(
    flow: Flow<"sign_up" | "email_sign_in">,
    caller: Caller,
  ): Promise<SignInResult> {
    const user = await this.#confirmed(flow);
    return this.#complete(user, ["email"], flow.payload.redirect, caller);
  }

  /** The person whose address was just confirmed, added now if they are new. A password from a sign-up is kept only for a new account. */
  async #confirmed(flow: Flow<"sign_up" | "email_sign_in">): Promise<User> {
    const { users, logger } = this.options;
    const email = flow.email ?? refuse("link_invalid");
    const known = await users.byEmail(email);
    if (known !== undefined) return known;
    if (!this.options.isSignUpOpen) refuse("sign_up_closed");
    if (this.options.isDisposable(email)) refuse("email_not_allowed");
    const details = "passwordHash" in flow.payload ? flow.payload : undefined;
    const added = await users.add({
      email,
      name: details?.name,
      passwordHash: details?.passwordHash,
    });
    if (added === undefined) return this.#confirmed(flow);
    logger.info({ userId: added.id }, "user added");
    return added;
  }

  provider(
    user: User,
    redirect: AppRedirect,
    caller: Caller,
  ): Promise<SignInResult> {
    return this.#complete(user, ["oauth"], redirect, caller);
  }

  async mfa(
    mfaToken: string,
    code: string,
    caller: Caller,
  ): Promise<SignInResult> {
    const { flows, mfa, logger } = this.options;
    const flow = await flows.attempt("mfa", mfaToken);
    const userId = flow?.userId ?? refuse("code_invalid");
    const method = await mfa.prove(userId, code);
    if (method === undefined) {
      logger.info({ userId, address: caller.address }, "wrong second factor");
      refuse("code_invalid");
    }
    const spent = await flows.spend(["mfa"], mfaToken);
    if (spent === undefined) refuse("code_invalid");
    const { methods, redirect } = spent.payload;
    return this.#deliver(userId, [...methods, method], redirect, caller);
  }

  async #complete(
    user: User,
    methods: readonly AuthMethod[],
    redirect: AppRedirect | undefined,
    caller: Caller,
  ): Promise<SignInResult> {
    if (user.disabledAt !== null) refuse("account_disabled");
    if (!(await this.options.mfa.isOn(user.id))) {
      return this.#deliver(user.id, methods, redirect, caller);
    }
    const mfaToken = await this.options.flows.start({
      kind: "mfa",
      userId: user.id,
      payload: { methods: [...methods], redirect },
    });
    return { kind: "mfa", mfaToken };
  }

  /** Everything is proved: tokens for a direct call, or a one-time code for an app that sent the person here. */
  async #deliver(
    userId: string,
    methods: readonly AuthMethod[],
    redirect: AppRedirect | undefined,
    caller: Caller,
  ): Promise<SignInResult> {
    if (redirect === undefined) {
      const tokens = await this.#startSession(userId, methods, caller);
      return { kind: "tokens", tokens };
    }
    const code = await this.options.flows.start({
      kind: "handover",
      userId,
      payload: { methods: [...methods], challenge: redirect.challenge },
    });
    const url = withParameters(redirect.to, { code, state: redirect.state });
    return { kind: "redirect", url };
  }

  async #startSession(
    userId: string,
    methods: readonly AuthMethod[],
    caller: Caller,
  ): Promise<Tokens> {
    const user = await this.options.users.byId(userId);
    if (user === undefined) refuse("grant_invalid");
    if (user.disabledAt !== null) refuse("account_disabled");
    const tokens = await this.options.sessions.start(user, methods, caller);
    this.options.logger.info(
      { userId, methods, address: caller.address },
      "signed in",
    );
    return tokens;
  }

  /** The app trades its code. A wrong verifier spends the code too, since whoever sent it was not the app. */
  async exchange(
    code: string,
    verifier: string,
    caller: Caller,
  ): Promise<Tokens> {
    const flow = await this.options.flows.spend(["handover"], code);
    const userId = flow?.userId;
    if (flow === undefined || !userId) refuse("grant_invalid");
    if (!matchesChallenge(verifier, flow.payload.challenge)) {
      refuse("grant_invalid");
    }
    return this.#startSession(userId, flow.payload.methods, caller);
  }

  async forgotPassword(
    email: string,
    redirect: AppRedirect | undefined,
    caller: Caller,
  ): Promise<string> {
    const { flows, users, messages, links, mailer } = this.options;
    await this.options.limits.takeEmail(caller.address, email);
    const user = await users.byEmail(email);
    const flow = await flows.startEmailed({
      kind: "password_reset",
      email,
      userId: user?.id,
      payload: { redirect },
    });
    const message: MessageLinks = {
      to: email,
      code: flow.code,
      url: links.reset(flow.token),
    };
    if (user !== undefined) mailer.send(messages.passwordReset(message));
    return flow.handle;
  }

  async resetByCode(
    handle: string,
    code: string,
    password: string,
  ): Promise<void> {
    this.options.passwords.check(password, "");
    const flow = await this.options.flows.spendCode(
      ["password_reset"],
      handle,
      code,
    );
    await this.#reset(flow ?? refuse("code_invalid"), password);
  }

  async resetByLink(
    token: string,
    password: string,
  ): Promise<Flow<"password_reset">> {
    this.options.passwords.check(password, "");
    const flow = await this.options.flows.spend(["password_reset"], token);
    if (flow === undefined) refuse("link_invalid");
    await this.#reset(flow, password);
    return flow;
  }

  isResetLink(token: string): Promise<boolean> {
    return this.options.flows
      .peek(["password_reset"], token)
      .then((flow) => flow !== undefined);
  }

  async #reset(flow: Flow<"password_reset">, password: string): Promise<void> {
    const { userId } = flow;
    const user = userId ? await this.options.users.byId(userId) : undefined;
    if (user === undefined) refuse("link_invalid");
    const { users, passwords } = this.options;
    passwords.check(password, user.email);
    const passwordHash = await passwords.hash(password);
    await users.change(user.id, { passwordHash });
    this.#tellPasswordChanged(user);
  }

  #tellPasswordChanged(user: User): void {
    const { mailer, messages, logger } = this.options;
    mailer.send(messages.passwordChanged(user.email));
    logger.info({ userId: user.id }, "password changed");
  }

  isPassword(password: string, hash: string): Promise<boolean> {
    return this.options.passwords.verify(password, hash);
  }

  /** Also ends every open step, such as a sign-in link an attacker asked for earlier. */
  async setPassword(user: User, password: string): Promise<void> {
    const { users, passwords, flows } = this.options;
    passwords.check(password, user.email);
    await users.setPassword(user.id, await passwords.hash(password));
    await flows.endAllOf(user);
    this.#tellPasswordChanged(user);
  }
}
