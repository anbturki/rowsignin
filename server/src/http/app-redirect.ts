import { z } from "zod";
import type { AppRedirect } from "../accounts/flows";
import { refuse } from "../errors";
import { checkRedirect } from "../security/redirects";

const MAX_STATE_LENGTH = 1000;

/** RFC 7636 section 4.2: the base64url form of a SHA-256 hash. */
const challengeSchema = z.string().regex(/^[A-Za-z0-9_-]{43}$/);

/** The fields a request names its app with, in a query or a body alike. */
export const redirectFields = {
  redirect_to: z.string().max(2000).optional(),
  code_challenge: challengeSchema.optional(),
  state: z.string().max(MAX_STATE_LENGTH).optional(),
};
const fieldsSchema = z.object(redirectFields);
export type RedirectFields = z.output<typeof fieldsSchema>;

/** The redirect and its challenge come together or not at all: a code without a challenge could be used by whoever sees it. */
export function appRedirectOf(
  fields: RedirectFields,
  allowed: readonly string[],
): AppRedirect | undefined {
  const { redirect_to, code_challenge, state } = fields;
  if (redirect_to === undefined && code_challenge === undefined)
    return undefined;
  if (redirect_to === undefined || code_challenge === undefined) {
    refuse("unprocessable");
  }
  return {
    to: checkRedirect(redirect_to, allowed),
    challenge: code_challenge,
    state,
  };
}

export function requiredRedirectOf(
  fields: RedirectFields,
  allowed: readonly string[],
): AppRedirect {
  return appRedirectOf(fields, allowed) ?? refuse("unprocessable");
}

export function fieldsOf(redirect: AppRedirect): Record<string, string> {
  const fields = {
    redirect_to: redirect.to,
    code_challenge: redirect.challenge,
  };
  return redirect.state === undefined
    ? fields
    : { ...fields, state: redirect.state };
}
