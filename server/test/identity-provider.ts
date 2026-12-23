import { exportJWK, generateKeyPair, type JWTPayload, SignJWT } from "jose";

export interface Person {
  readonly sub: string;
  readonly email: string;
  readonly email_verified: boolean;
}

interface Grant {
  readonly person: Person;
  readonly nonce: string | undefined;
  readonly challenge: string;
}

const NOBODY: Person = { sub: "", email: "", email_verified: false };
const CLIENT_ID = "test-app";
const KEY_ID = "provider-key";

const isProof = (verifier: string, challenge: string) =>
  new Bun.CryptoHasher("sha256").update(verifier).digest("base64url") ===
  challenge;

const signed = (claims: JWTPayload, key: CryptoKey) =>
  new SignJWT(claims)
    .setProtectedHeader({ alg: "RS256", kid: KEY_ID })
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(key);

const metadataOf = (issuer: string) => ({
  issuer,
  authorization_endpoint: `${issuer}/authorize`,
  token_endpoint: `${issuer}/token`,
  jwks_uri: `${issuer}/jwks`,
  id_token_signing_alg_values_supported: ["RS256"],
});

/** A real OpenID Connect provider for one person at a time, who always says yes. */
export async function startIdentityProvider(port: number) {
  const issuer = `http://127.0.0.1:${port}`;
  const pair = await generateKeyPair("RS256");
  const key = { ...(await exportJWK(pair.publicKey)), kid: KEY_ID, use: "sig" };
  const grants = new Map<string, Grant>();

  let current = NOBODY;

  function authorize(url: URL): Response {
    const query = url.searchParams;
    const code = crypto.randomUUID();
    const nonce = query.get("nonce") ?? undefined;
    const challenge = query.get("code_challenge") ?? "";
    grants.set(code, { person: current, nonce, challenge });
    const back = new URL(query.get("redirect_uri") ?? "");
    back.searchParams.set("code", code);
    back.searchParams.set("state", query.get("state") ?? "");
    return Response.redirect(back.href, 302);
  }

  async function token(request: Request): Promise<Response> {
    const form = new URLSearchParams(await request.text());
    const grant = grants.get(form.get("code") ?? "");
    const verifier = form.get("code_verifier") ?? "";
    if (grant === undefined || !isProof(verifier, grant.challenge)) {
      return Response.json({ error: "invalid_grant" }, { status: 400 });
    }
    const { person, nonce } = grant;
    const claims = { ...person, nonce, iss: issuer, aud: CLIENT_ID };
    const idToken = await signed(claims, pair.privateKey);
    return Response.json({
      access_token: crypto.randomUUID(),
      token_type: "Bearer",
      id_token: idToken,
    });
  }

  const server = Bun.serve({
    port,
    hostname: "127.0.0.1",
    routes: {
      "/.well-known/openid-configuration": () =>
        Response.json(metadataOf(issuer)),
      "/jwks": () => Response.json({ keys: [key] }),
      "/authorize": (request) => authorize(new URL(request.url)),
      "/token": token,
    },
  });
  return {
    issuer,
    clientId: CLIENT_ID,
    become: (person: Person) => {
      current = person;
    },
    stop: () => server.stop(true),
  };
}
