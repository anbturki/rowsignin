import type { Metadata } from "../database/database";
import { refuse } from "../errors";
import type { Logger } from "../logger";
import type { Passwords } from "../security/passwords";
import type { Sessions, User } from "../tokens/sessions";
import type { SigningKeys } from "../tokens/signing-keys";
import type { Flows } from "./flows";
import type { Mfa } from "./mfa";
import type { UserChange, Users } from "./users";

export interface AdministrationOptions {
  readonly users: Users;
  readonly sessions: Sessions;
  readonly flows: Flows;
  readonly mfa: Mfa;
  readonly passwords: Passwords;
  readonly keys: SigningKeys;
  readonly logger: Logger;
}

/** What the holder of the secret key does to anyone's account. */
export class Administration {
  constructor(private readonly options: AdministrationOptions) {}

  async #require(id: string): Promise<User> {
    return (await this.options.users.byId(id)) ?? refuse("user_not_found");
  }

  async #passwordHashOf(password: string | undefined, email: string) {
    if (password === undefined) return undefined;
    this.options.passwords.check(password, email);
    return this.options.passwords.hash(password);
  }

  list(...options: Parameters<Users["list"]>) {
    return this.options.users.list(...options);
  }

  get(id: string): Promise<User> {
    return this.#require(id);
  }

  async add(request: {
    readonly email: string;
    readonly name?: string;
    readonly password?: string;
    readonly appMetadata?: Metadata;
    readonly userMetadata?: Metadata;
  }): Promise<User> {
    const { password, ...user } = request;
    const passwordHash = await this.#passwordHashOf(password, user.email);
    const added = await this.options.users.add({ ...user, passwordHash });
    if (added === undefined) refuse("email_taken");
    this.options.logger.info({ userId: added.id }, "user added by secret key");
    return added;
  }

  async change(
    id: string,
    request: Omit<UserChange, "passwordHash"> & { readonly password?: string },
  ): Promise<User> {
    const { password, ...change } = request;
    const before = await this.#require(id);
    const email = change.email ?? before.email;
    const passwordHash = await this.#passwordHashOf(password, email);
    const user = await this.options.users.change(id, {
      ...change,
      passwordHash,
    });
    this.options.logger.info({ userId: id }, "user changed by secret key");
    return user;
  }

  async remove(id: string): Promise<void> {
    const user = await this.#require(id);
    await this.options.users.remove(id);
    await this.options.flows.endAllOf(user);
    this.options.logger.info({ userId: id }, "user deleted by secret key");
  }

  async signOut(id: string): Promise<void> {
    const user = await this.#require(id);
    await this.options.flows.endAllOf(user);
    await this.options.sessions.endAllOf(id);
    this.options.logger.info({ userId: id }, "user signed out by secret key");
  }

  async removeMfa(id: string): Promise<void> {
    await this.#require(id);
    await this.options.mfa.remove(id);
    this.options.logger.info(
      { userId: id },
      "second factor removed by secret key",
    );
  }

  /** Their next sign-in with a provider links it again, if it vouches for their address. */
  async removeProviders(id: string): Promise<void> {
    const user = await this.#require(id);
    await this.options.users.unlink(id);
    await this.options.flows.endAllOf(user);
    await this.options.sessions.endAllOf(id);
    this.options.logger.info({ userId: id }, "providers removed by secret key");
  }

  async rotateKeys(revoke: boolean): Promise<void> {
    await this.options.keys.rotate({ revoke });
    this.options.logger.warn({ revoke }, "signing keys rotated by secret key");
  }
}
