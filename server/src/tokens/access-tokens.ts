import { jwtVerify, SignJWT } from "jose";
import { z } from "zod";
import { ACCESS_ROLE, type AuthMethod, MFA_METHODS } from "../constants";
import type { Metadata } from "../database/database";
import { refuse } from "../errors";
import { SIGNING_ALGORITHM, type SigningKeys } from "./signing-keys";

const TOKEN_TYPE = "JWT";
const claimsSchema = z.object({ sub: z.uuid(), session_id: z.uuid() });

export interface AccessTokenSubject {
  readonly userId: string;
  readonly sessionId: string;
  readonly email: string;
  readonly methods: readonly AuthMethod[];
  readonly appMetadata: Metadata;
}

export interface AccessTokensOptions {
  readonly keys: SigningKeys;
  readonly issuer: string;
  readonly audience: string;
  readonly seconds: number;
}

/** `aal2` once a second factor was proved, in the sense of NIST SP 800-63B. */
export function assuranceOf(methods: readonly AuthMethod[]): "aal1" | "aal2" {
  const factors: readonly AuthMethod[] = MFA_METHODS;
  return methods.some((method) => factors.includes(method)) ? "aal2" : "aal1";
}

export class AccessTokens {
  constructor(private readonly options: AccessTokensOptions) {}

  get seconds(): number {
    return this.options.seconds;
  }

  async sign(subject: AccessTokenSubject): Promise<string> {
    const { keys, issuer, audience, seconds } = this.options;
    const { current } = await keys.read();
    return new SignJWT({
      role: ACCESS_ROLE,
      session_id: subject.sessionId,
      email: subject.email,
      aal: assuranceOf(subject.methods),
      amr: subject.methods,
      app_metadata: subject.appMetadata,
    })
      .setProtectedHeader({
        alg: SIGNING_ALGORITHM,
        typ: TOKEN_TYPE,
        kid: current.id,
      })
      .setIssuer(issuer)
      .setAudience(audience)
      .setSubject(subject.userId)
      .setIssuedAt()
      .setExpirationTime(`${seconds}s`)
      .sign(current.key);
  }

  async verify(token: string) {
    const { keys, issuer, audience } = this.options;
    const { resolve } = await keys.read();
    const verified = await jwtVerify(token, resolve, {
      issuer,
      audience,
      algorithms: [SIGNING_ALGORITHM],
      typ: TOKEN_TYPE,
      requiredClaims: ["exp", "iat"],
    }).catch((cause) => refuse("access_token_invalid", { cause }));
    const claims = claimsSchema.safeParse(verified.payload);
    if (!claims.success) refuse("access_token_invalid");
    return { userId: claims.data.sub, sessionId: claims.data.session_id };
  }
}
