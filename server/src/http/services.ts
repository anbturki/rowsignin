import type { Account } from "../accounts/account";
import type { Administration } from "../accounts/administration";
import type { Providers } from "../accounts/providers";
import type { SignIn } from "../accounts/sign-in";
import type { Logger } from "../logger";
import type { RateLimits } from "../security/rate-limits";
import type { TrustedProxies } from "../security/trusted-proxies";
import type { Settings } from "../settings";
import type { Sessions } from "../tokens/sessions";
import type { SigningKeys } from "../tokens/signing-keys";

/** What the routes call. */
export interface Services {
  readonly settings: Settings;
  readonly signIn: SignIn;
  readonly account: Account;
  readonly administration: Administration;
  readonly providers: Providers;
  readonly sessions: Sessions;
  readonly keys: SigningKeys;
  readonly limits: RateLimits;
  readonly proxies: TrustedProxies;
  readonly logger: Logger;
  readonly isReady: () => Promise<boolean>;
}
