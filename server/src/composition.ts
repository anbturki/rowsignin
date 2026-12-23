import type { Pool } from "pg";
import { Account } from "./accounts/account";
import { Administration } from "./accounts/administration";
import { Flows } from "./accounts/flows";
import { Mfa } from "./accounts/mfa";
import { Providers } from "./accounts/providers";
import { SignIn } from "./accounts/sign-in";
import { Users } from "./accounts/users";
import { openDatabase } from "./database/database";
import { migrate } from "./database/migrate";
import { Mailer } from "./email/mailer";
import { Messages } from "./email/messages";
import type { Services } from "./http/services";
import type { Logger } from "./logger";
import { startMaintenance } from "./maintenance";
import { PAGE_PATHS } from "./pages/views";
import { disposableCheck } from "./security/email-addresses";
import { Passwords } from "./security/passwords";
import { RateLimits } from "./security/rate-limits";
import { Vault } from "./security/secrets";
import { TrustedProxies } from "./security/trusted-proxies";
import type { Settings } from "./settings";
import { AccessTokens } from "./tokens/access-tokens";
import { Sessions } from "./tokens/sessions";
import { SigningKeys } from "./tokens/signing-keys";

function linksOf(settings: Settings) {
  const linkTo = (path: string) => (token: string) =>
    `${settings.PUBLIC_URL}${path}?token=${token}`;
  return {
    confirm: linkTo(PAGE_PATHS.confirm),
    reset: linkTo(PAGE_PATHS.reset),
  };
}

function buildTokens(
  settings: Settings,
  opened: ReturnType<typeof openDatabase>,
  vault: Vault,
) {
  const { database } = opened;
  const keys = new SigningKeys({
    database,
    vault,
    rotationDays: settings.KEY_ROTATION_DAYS,
    accessTokenSeconds: settings.ACCESS_TOKEN_SECONDS,
  });
  const accessTokens = new AccessTokens({
    keys,
    issuer: settings.issuer,
    audience: settings.JWT_AUDIENCE,
    seconds: settings.ACCESS_TOKEN_SECONDS,
  });
  const sessions = new Sessions({
    database,
    accessTokens,
    vault,
    idleDays: settings.SESSION_IDLE_DAYS,
    maxDays: settings.SESSION_MAX_DAYS,
  });
  return { keys, sessions };
}

const answers = (pool: Pool) =>
  pool.query("select 1").then(
    () => true,
    () => false,
  );

const openMailer = (settings: Settings, logger: Logger) =>
  new Mailer({
    url: settings.SMTP_URL,
    from: settings.EMAIL_FROM,
    allowPlaintext: settings.SMTP_ALLOW_PLAINTEXT,
    logger,
  });

interface Parts {
  readonly settings: Settings;
  readonly logger: Logger;
  readonly opened: ReturnType<typeof openDatabase>;
  readonly vault: Vault;
  readonly mailer: Mailer;
}

function buildAccounts(parts: Parts) {
  const { settings, logger, opened, vault, mailer } = parts;
  const { database, dialect } = opened;
  const { keys, sessions } = buildTokens(settings, opened, vault);
  const isDisposable = disposableCheck(settings.BLOCK_DISPOSABLE_EMAILS);
  const shared = {
    users: new Users(database),
    flows: new Flows(database, vault),
    passwords: new Passwords(settings.PASSWORD_MIN_LENGTH),
    limits: new RateLimits(database),
    messages: new Messages(settings.APP_NAME),
    mfa: new Mfa({ database, vault, sessions, appName: settings.APP_NAME }),
    sessions,
    keys,
    mailer,
    logger,
  };
  const signIn = new SignIn({
    ...shared,
    links: linksOf(settings),
    isSignUpOpen: settings.SIGN_UP === "open",
    isDisposable,
  });
  const engineSecret = vault.engineSecret;
  return {
    ...shared,
    signIn,
    account: new Account({ ...shared, signIn }),
    administration: new Administration(shared),
    providers: new Providers({
      ...shared,
      settings,
      dialect,
      database,
      engineSecret,
      isDisposable,
    }),
  };
}

/** Everything the server is made of, in the one place that knows all of it. */
export async function compose(settings: Settings, logger: Logger) {
  const opened = openDatabase({
    url: settings.DATABASE_URL,
    poolSize: settings.DATABASE_POOL_SIZE,
    logger,
  });
  const { database, pool } = opened;
  await migrate(pool, logger);
  const vault = new Vault(
    settings.ENCRYPTION_KEY,
    settings.ENCRYPTION_KEY_PREVIOUS,
  );
  const mailer = openMailer(settings, logger);
  const accounts = buildAccounts({ settings, logger, opened, vault, mailer });
  const { keys, mfa } = accounts;
  const stopMaintenance = await startMaintenance({
    database,
    keys,
    mfa,
    logger,
  });
  const proxies = new TrustedProxies(settings.TRUSTED_PROXIES, logger);
  const stopProxies = await proxies.start();
  const services: Services = {
    ...accounts,
    proxies,
    settings,
    isReady: () => answers(pool),
  };
  const close = async () => {
    stopMaintenance();
    stopProxies();
    await mailer.close();
    await pool.end();
  };
  return { services, close };
}
