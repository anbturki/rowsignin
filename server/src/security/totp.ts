import { createHmac, randomBytes } from "node:crypto";
import { isEqual } from "./secrets";

const STEP_SECONDS = 30;
const DIGITS = 6;
const SECRET_BYTES = 20;
/** One step either way, for clocks that differ (RFC 6238 section 5.2). */
const DRIFT_STEPS = [0, -1, 1] as const;
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** RFC 4648 section 6, without padding: the form authenticator apps read. */
export function base32Of(bytes: Uint8Array): string {
  const bits = Array.from(bytes, (byte) => byte.toString(2).padStart(8, "0"));
  const groups = bits.join("").match(/.{1,5}/g) ?? [];
  return groups
    .map((group) => BASE32[Number.parseInt(group.padEnd(5, "0"), 2)])
    .join("");
}

export const newTotpSecret = () => randomBytes(SECRET_BYTES);

/** RFC 4226 section 5.3. */
function codeAt(secret: Uint8Array, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac("sha1", secret).update(counter).digest();
  const offset = (digest.at(-1) ?? 0) & 0x0f;
  const number = digest.readUInt32BE(offset) & 0x7fffffff;
  return (number % 10 ** DIGITS).toString().padStart(DIGITS, "0");
}

/** The step a code belongs to, or `undefined`. A step up to `lastStep` was used already and never matches again. */
export function matchingStep(
  secret: Uint8Array,
  code: string,
  lastStep: number,
): number | undefined {
  const now = Math.floor(Date.now() / 1000 / STEP_SECONDS);
  const steps = DRIFT_STEPS.map((drift) => now + drift);
  return steps.find(
    (step) => step > lastStep && isEqual(codeAt(secret, step), code),
  );
}

/** The address authenticator apps read from a QR code. */
export function totpUriOf(
  secret: Uint8Array,
  issuer: string,
  account: string,
): string {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  const parameters = `secret=${base32Of(secret)}&issuer=${encodeURIComponent(issuer)}`;
  return `otpauth://totp/${label}?${parameters}`;
}
