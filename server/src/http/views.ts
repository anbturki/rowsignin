import type { SignInResult } from "../accounts/sign-in";
import { MFA_METHODS } from "../constants";
import type { Tokens, User } from "../tokens/sessions";

export function userView(user: User) {
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    app_metadata: user.appMetadata ?? {},
    user_metadata: user.userMetadata ?? {},
    created_at: user.createdAt.toISOString(),
    disabled_at: user.disabledAt?.toISOString() ?? null,
  };
}

/** RFC 6749 section 5.1, with the user beside the tokens. */
export function tokensView(tokens: Tokens) {
  return {
    access_token: tokens.accessToken,
    token_type: "bearer",
    expires_in: tokens.expiresIn,
    refresh_token: tokens.refreshToken,
    user: userView(tokens.user),
  };
}

export function resultView(result: SignInResult) {
  if (result.kind === "tokens") return tokensView(result.tokens);
  if (result.kind === "redirect") return { redirect_to: result.url };
  return {
    mfa_required: true,
    mfa_token: result.mfaToken,
    mfa_methods: MFA_METHODS,
  };
}
