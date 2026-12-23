import { createGuardedFetch } from "fetchwarden";
import { compose } from "./composition";
import { serve } from "./http/server";
import { createLogger } from "./logger";
import { readSettings, type Settings } from "./settings";

function settingsOrExit(): Settings {
  try {
    return readSettings(process.env);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    createLogger("info").fatal(message);
    process.exit(1);
  }
}

const settings = settingsOrExit();
const logger = createLogger(settings.LOG_LEVEL);

// Every request out goes to a sign-in provider, whose documents name further addresses.
const isPrivateIssuer = settings.OIDC_ALLOW_PRIVATE && settings.OIDC_ISSUER;
globalThis.fetch = Object.assign(
  createGuardedFetch({
    allowOrigins: isPrivateIssuer ? [isPrivateIssuer] : [],
  }),
  { preconnect: () => undefined },
);

const { services, close } = await compose(settings, logger);
const server = serve(services);
logger.info({ port: server.port, url: settings.PUBLIC_URL }, "listening");

let isStopping = false;
async function stop(): Promise<void> {
  if (isStopping) return;
  isStopping = true;
  await server.stop();
  await close();
  process.exit(0);
}
process.on("SIGTERM", stop);
process.on("SIGINT", stop);
