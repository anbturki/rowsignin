const VERIFIER_BYTES = 32;

function base64UrlOf(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

export const randomToken = () =>
  base64UrlOf(crypto.getRandomValues(new Uint8Array(VERIFIER_BYTES)));

/** RFC 7636 section 4.2, method S256. */
export async function challengeOf(verifier: string): Promise<string> {
  const bytes = new TextEncoder().encode(verifier);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return base64UrlOf(new Uint8Array(digest));
}
