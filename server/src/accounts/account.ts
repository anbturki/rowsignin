import type { Metadata } from "../database/database";
import type { Mailer } from "../email/mailer";
import type { Messages } from "../email/messages";
import { refuse } from "../errors";
import type { RateLimits } from "../security/rate-limits";
import type { Caller, Session, Sessions, User } from "../tokens/sessions";
import type { Flows } from "./flows";
import { type Mfa, requireFresh } from "./mfa";
import type { SignIn } from "./sign-in";
import type { Users } from "./users";

export interface Live {
  readonly user: User;
  readonly session: Session;
}

export interface AccountOptions {
  readonly users: Users;
  readonly flows: Flows;
  readonly mfa: Mfa;
  readonly sessions: Sessions;
  readonly signIn: SignIn;
  readonly limits: RateLimits;
  readonly mailer: Mailer;
  readonly messages: Messages;
}

/** What signed-in people do to their own account. */
export class Account {
  constructor(private readonly options: AccountOptions) {}

  change(
    live: Live,
    change: { readonly name?: string; readonly userMetadata?: Metadata },
  ): Promise<User> {
    return this.options.users.change(live.user.id, change);
  }

  /** Asks for the current password, or for a recent sign-in where there is none yet. */
  async changePassword(
    { user, session }: Live,
    request: { readonly password: string; readonly currentPassword?: string },
    caller: Caller,
  ): Promise<void> {
    const { users, limits, signIn, sessions } = this.options;
    const { password, currentPassword } = request;
    const hash = await users.passwordHashOf(user.id);
    if (hash === undefined) {
      requireFresh(session);
    } else {
      await limits.takePassword(caller.address, user.email);
      const isRight = await signIn.isPassword(currentPassword ?? "", hash);
      if (!isRight) refuse("credentials_invalid");
    }
    await signIn.setPassword(user, password);
    await sessions.end(session, "others");
  }

  enrolMfa({ user, session }: Live) {
    return this.options.mfa.enrol(user, session);
  }

  async confirmMfa({ user, session }: Live, code: string) {
    const { mfa, flows, sessions, mailer, messages } = this.options;
    const confirmed = await mfa.confirm(user, session, code);
    await flows.endAllOf(user);
    mailer.send(messages.mfaChanged(user.email, true));
    return {
      recoveryCodes: confirmed.recoveryCodes,
      accessToken: await sessions.sign(user, confirmed.session),
    };
  }

  async turnOffMfa({ user }: Live, code: string): Promise<void> {
    const { mfa, mailer, messages } = this.options;
    await mfa.turnOff(user.id, code);
    mailer.send(messages.mfaChanged(user.email, false));
  }

  renewRecoveryCodes({ user }: Live, code: string): Promise<string[]> {
    return this.options.mfa.renewRecoveryCodes(user.id, code);
  }

  signOut({ session }: Live, scope: Parameters<Sessions["end"]>[1]) {
    return this.options.sessions.end(session, scope);
  }
}
