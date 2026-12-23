import { createSend, type Fetch, type Send } from "./request.js";
import type { NewUser, User, UserChange, UserPage } from "./types.js";

export interface AdminClientOptions {
  readonly url: string;
  /** `AUTH_SECRET_KEY`. Keep it on your servers. */
  readonly secretKey: string;
  readonly fetch?: Fetch;
}

export class AdminClient {
  readonly #send: Send;
  readonly #secretKey: string;

  constructor(options: AdminClientOptions) {
    this.#send = createSend(options.url, options.fetch);
    this.#secretKey = options.secretKey;
  }

  #call<Answer>(
    method: "GET" | "POST" | "PATCH" | "DELETE",
    path: string,
    body?: unknown,
  ): Promise<Answer> {
    const bearer = this.#secretKey;
    return this.#send<Answer>({ method, path: `/admin${path}`, body, bearer });
  }

  /** Newest first. */
  listUsers(
    options: { limit?: number; cursor?: string; email?: string } = {},
  ): Promise<UserPage> {
    const query = new URLSearchParams();
    for (const [name, value] of Object.entries(options)) {
      if (value !== undefined) query.set(name, String(value));
    }
    return this.#call("GET", `/users?${query}`);
  }

  /** The address counts as confirmed, so add only people you know own it. */
  createUser(user: NewUser): Promise<User> {
    return this.#call("POST", "/users", user);
  }

  getUser(id: string): Promise<User> {
    return this.#call("GET", `/users/${encodeURIComponent(id)}`);
  }

  updateUser(id: string, change: UserChange): Promise<User> {
    return this.#call("PATCH", `/users/${encodeURIComponent(id)}`, change);
  }

  deleteUser(id: string): Promise<void> {
    return this.#call("DELETE", `/users/${encodeURIComponent(id)}`);
  }

  signOutUser(id: string): Promise<void> {
    return this.#call("POST", `/users/${encodeURIComponent(id)}/sign-out`);
  }

  removeMfa(id: string): Promise<void> {
    return this.#call("DELETE", `/users/${encodeURIComponent(id)}/mfa`);
  }

  /** Forgets the providers they signed in with, and ends their sessions. */
  removeProviders(id: string): Promise<void> {
    return this.#call("DELETE", `/users/${encodeURIComponent(id)}/providers`);
  }

  /** With `revoke`, every access token signed so far stops working at once. */
  rotateKeys(options: { revoke?: boolean } = {}): Promise<void> {
    return this.#call("POST", "/keys/rotate", options);
  }
}
