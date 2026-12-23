import { readFileSync } from "node:fs";
import { join } from "node:path";
import { hashPassword, verifyPassword } from "better-auth/crypto";
import { refuse } from "../errors";

const LIST = join(
  import.meta.dir,
  "../../data/common-passwords/xato-net-10-million-passwords-100000.txt",
);
/** Each hash takes 16 MiB and a good part of a second of one core. */
const MAX_RUNNING = 4;
const MAX_WAITING = 100;

/** Lets a few hashes run at once, and turns callers away once too many wait. */
class Gate {
  #running = 0;
  readonly #waiting: (() => void)[] = [];

  async run<T>(work: () => Promise<T>): Promise<T> {
    if (this.#running >= MAX_RUNNING) {
      if (this.#waiting.length >= MAX_WAITING) refuse("unavailable");
      await new Promise<void>((resume) => this.#waiting.push(resume));
    } else {
      this.#running += 1;
    }
    try {
      return await work();
    } finally {
      const next = this.#waiting.shift();
      if (next === undefined) this.#running -= 1;
      else next();
    }
  }
}

export class Passwords {
  readonly #gate = new Gate();
  readonly #common = new Set(readFileSync(LIST, "utf8").split("\n"));
  readonly #unknownUser = hashPassword(crypto.randomUUID());

  constructor(private readonly minLength: number) {}

  /** NIST SP 800-63B section 3.1.1.2: a length and a list of common passwords, no rules on characters. */
  check(password: string, email: string): void {
    const lower = password.toLowerCase();
    const isWeak =
      password.length < this.minLength ||
      this.#common.has(lower) ||
      lower === email;
    if (isWeak) refuse("password_too_weak");
  }

  hash(password: string): Promise<string> {
    return this.#gate.run(() => hashPassword(password));
  }

  /** Takes as long for a user without a password, or no user at all. */
  async verify(password: string, hash: string | undefined): Promise<boolean> {
    const compared = hash ?? (await this.#unknownUser);
    const isRight = await this.#gate.run(() =>
      verifyPassword({ hash: compared, password }),
    );
    return isRight && hash !== undefined;
  }
}
