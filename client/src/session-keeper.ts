import { type Send, SignInError } from "./request.js";
import type { Session, SessionStorage, User } from "./types.js";

const EARLY_MS = 30_000;

export interface TokenAnswer {
  readonly access_token: string;
  readonly refresh_token: string;
  readonly expires_in: number;
  readonly user: User;
}

export function sessionOf(answer: TokenAnswer): Session {
  return {
    accessToken: answer.access_token,
    refreshToken: answer.refresh_token,
    expiresAt: Date.now() + answer.expires_in * 1000,
    user: answer.user,
  };
}

export function memoryStorage(): SessionStorage {
  const items = new Map<string, string>();
  return {
    getItem: (key) => items.get(key) ?? null,
    setItem: (key, value) => void items.set(key, value),
    removeItem: (key) => void items.delete(key),
  };
}

/** Other tabs share the storage, so only one of them may use a refresh token at a time. */
async function exclusively<T>(
  name: string,
  work: () => Promise<T>,
): Promise<T> {
  const locks = globalThis.navigator?.locks;
  return locks === undefined ? work() : await locks.request(name, work);
}

export class SessionKeeper {
  #refreshing: Promise<Session | undefined> | undefined;

  constructor(
    private readonly send: Send,
    private readonly storage: SessionStorage,
    private readonly key: string,
  ) {}

  async read(): Promise<Session | undefined> {
    const text = await this.storage.getItem(this.key);
    return text === null ? undefined : (JSON.parse(text) as Session);
  }

  async keep(session: Session): Promise<Session> {
    await this.storage.setItem(this.key, JSON.stringify(session));
    return session;
  }

  async forget(): Promise<void> {
    await this.storage.removeItem(this.key);
  }

  /** The session with an access token that still works, refreshed when it is about to end. */
  async live(): Promise<Session | undefined> {
    const session = await this.read();
    if (session === undefined || !this.#isEnding(session)) return session;
    return this.refresh(session.accessToken);
  }

  #isEnding(session: Session): boolean {
    return session.expiresAt - EARLY_MS <= Date.now();
  }

  /** `stale` is the access token to replace. If another call or tab already replaced it, that answer is used. */
  refresh(stale: string): Promise<Session | undefined> {
    this.#refreshing ??= exclusively(this.key, () =>
      this.#refresh(stale),
    ).finally(() => {
      this.#refreshing = undefined;
    });
    return this.#refreshing;
  }

  async #refresh(stale: string): Promise<Session | undefined> {
    const session = await this.read();
    if (session === undefined) return undefined;
    if (session.accessToken !== stale) return session;
    try {
      const answer = await this.send<TokenAnswer>({
        method: "POST",
        path: "/token",
        body: {
          grant_type: "refresh_token",
          refresh_token: session.refreshToken,
        },
      });
      return await this.keep(sessionOf(answer));
    } catch (error) {
      const isOver =
        error instanceof SignInError && error.code === "grant_invalid";
      if (!isOver) throw error;
      await this.forget();
      return undefined;
    }
  }
}
