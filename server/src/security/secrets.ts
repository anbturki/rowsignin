import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  hkdfSync,
  randomBytes,
  randomInt,
  timingSafeEqual,
} from "node:crypto";

const TOKEN_BYTES = 32;
const CODE_DIGITS = 8;
const CIPHER = "aes-256-gcm";
const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_ID_LENGTH = 8;
const PURPOSES = ["seal", "code", "refresh", "engine"] as const;
type Purpose = (typeof PURPOSES)[number];

export const newToken = () => randomBytes(TOKEN_BYTES).toString("base64url");

export const newCode = () =>
  randomInt(10 ** CODE_DIGITS)
    .toString()
    .padStart(CODE_DIGITS, "0");

/** For random tokens only: enough entropy that a plain hash cannot be guessed back. */
export const hashOf = (token: string) =>
  createHash("sha256").update(token).digest("base64url");

export function isEqual(left: string, right: string): boolean {
  const digests = [left, right].map((text) =>
    createHash("sha256").update(text).digest(),
  );
  const [first = Buffer.alloc(0), second = Buffer.alloc(1)] = digests;
  return timingSafeEqual(first, second);
}

function derive(secret: string, purpose: Purpose): Buffer {
  return Buffer.from(hkdfSync("sha256", secret, "", purpose, KEY_BYTES));
}

interface SealingKey {
  readonly id: string;
  readonly key: Buffer;
}

function sealingKeyOf(secret: string): SealingKey {
  const key = derive(secret, "seal");
  const id = createHash("sha256").update(key).digest("base64url");
  return { id: id.slice(0, KEY_ID_LENGTH), key };
}

/** Everything derived from the encryption key: sealing at rest, the hash of short codes, the engine's own secret. */
export class Vault {
  readonly #current: SealingKey;
  readonly #keys: readonly SealingKey[];
  readonly #codeKey: Buffer;
  readonly #refreshKey: Buffer;
  readonly engineSecret: string;

  constructor(secret: string, previous: string | undefined) {
    this.#current = sealingKeyOf(secret);
    this.#keys =
      previous === undefined
        ? [this.#current]
        : [this.#current, sealingKeyOf(previous)];
    this.#codeKey = derive(secret, "code");
    this.#refreshKey = derive(secret, "refresh");
    this.engineSecret = derive(secret, "engine").toString("base64url");
  }

  /** Always the same for one token, and out of reach for whoever holds only that token. */
  successorOf(refreshToken: string): string {
    const hmac = createHmac("sha256", this.#refreshKey);
    return hmac.update(refreshToken).digest("base64url");
  }

  /** `owner` is bound to the text, so a sealed value copied to another row does not open. */
  seal(text: string, owner: string): string {
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv(CIPHER, this.#current.key, iv);
    cipher.setAAD(Buffer.from(owner));
    const sealed = Buffer.concat([
      cipher.update(text, "utf8"),
      cipher.final(),
      cipher.getAuthTag(),
    ]);
    return [
      this.#current.id,
      iv.toString("base64url"),
      sealed.toString("base64url"),
    ].join(".");
  }

  open(sealed: string, owner: string): string {
    const [id, iv = "", data = ""] = sealed.split(".");
    const found = this.#keys.find((candidate) => candidate.id === id);
    if (found === undefined) {
      throw new Error(
        "A stored secret was sealed with another encryption key.",
      );
    }
    const bytes = Buffer.from(data, "base64url");
    const decipher = createDecipheriv(
      CIPHER,
      found.key,
      Buffer.from(iv, "base64url"),
      { authTagLength: TAG_BYTES },
    );
    decipher.setAAD(Buffer.from(owner));
    decipher.setAuthTag(bytes.subarray(-TAG_BYTES));
    return Buffer.concat([
      decipher.update(bytes.subarray(0, -TAG_BYTES)),
      decipher.final(),
    ]).toString("utf8");
  }

  isCurrent(sealed: string): boolean {
    return sealed.startsWith(`${this.#current.id}.`);
  }

  /** A keyed hash, since a million codes are quickly tried against a plain one. */
  hashCode(code: string, owner: string): string {
    return createHmac("sha256", this.#codeKey)
      .update(`${owner}:${code}`)
      .digest("base64url");
  }
}
