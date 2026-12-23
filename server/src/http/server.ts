import { API_PATH, MAX_BODY_BYTES } from "../constants";
import { AppError } from "../errors";
import { clientAddressOf } from "../security/client-address";
import { adminRoutes } from "./admin-routes";
import { apiRoutes } from "./api-routes";
import { createCors } from "./cors";
import { PageRoutes } from "./page-routes";
import { type Context, isApiPath } from "./request";
import { asAppError, json, problem } from "./response";
import { createRouter, type Route } from "./router";
import type { Services } from "./services";

/** Read by other servers often and cheap to answer, so never counted. */
const UNCOUNTED_PATHS: ReadonlySet<string> = new Set([
  "/healthz",
  "/readyz",
  `${API_PATH}/jwks.json`,
  "/auth/style.css",
]);
const CLIENT_ERROR = 500;

function healthRoutes(services: Services): Route[] {
  return [
    { method: "GET", path: "/healthz", handler: () => json({ status: "ok" }) },
    {
      method: "GET",
      path: "/readyz",
      handler: async () => {
        const isReady = await services.isReady();
        return json({ status: isReady ? "ok" : "down" }, isReady ? 200 : 503);
      },
    },
  ];
}

function createDispatch(services: Services, pages: PageRoutes) {
  const { limits } = services;
  const find = createRouter([
    ...healthRoutes(services),
    ...apiRoutes(services),
    ...adminRoutes(services),
    ...pages.routes(),
  ]);

  return async (context: Omit<Context, "params">): Promise<Response> => {
    const { request, url, address } = context;
    const found = find(request.method, url.pathname);
    if (found === undefined) throw new AppError("not_found");
    if (!UNCOUNTED_PATHS.has(url.pathname)) await limits.takeAddress(address);
    return found.handler({ ...context, params: found.params });
  };
}

function createRefusal(services: Services, pages: PageRoutes) {
  const { logger } = services;
  return (cause: unknown, url: URL, requestId: string): Response => {
    const error = asAppError(cause);
    if (error.status >= CLIENT_ERROR) {
      logger.error(
        { requestId, code: error.code, err: error.cause },
        "request failed",
      );
    }
    const isPage =
      !isApiPath(url.pathname) || url.pathname.includes("/callback/");
    return isPage ? pages.errorPage(error) : problem(error, requestId);
  };
}

export function createHandler(services: Services) {
  const { settings, logger } = services;
  const pages = new PageRoutes(services);
  const cors = createCors(settings);
  const route = createDispatch(services, pages);
  const refusal = createRefusal(services, pages);
  return async function handle(
    request: Request,
    peer: string,
  ): Promise<Response> {
    const url = new URL(request.url);
    const requestId = crypto.randomUUID();
    const startedAt = performance.now();
    const isPreflight = request.method === "OPTIONS" && isApiPath(url.pathname);
    const address = clientAddressOf(
      peer,
      request.headers,
      services.proxies.current,
    );
    const userAgent = request.headers.get("user-agent") ?? "";
    const response = isPreflight
      ? cors.preflight(request, url.pathname)
      : await route({ request, url, address, userAgent }).catch((cause) =>
          refusal(cause, url, requestId),
        );
    response.headers.set("x-request-id", requestId);
    logger.debug(
      {
        requestId,
        method: request.method,
        // Never the query: it can hold a link's token.
        path: url.pathname,
        status: response.status,
        ms: Math.round(performance.now() - startedAt),
      },
      "request",
    );
    return cors.apply(request, url.pathname, response);
  };
}

export function serve(services: Services) {
  const handle = createHandler(services);
  return Bun.serve({
    port: services.settings.PORT,
    maxRequestBodySize: MAX_BODY_BYTES,
    idleTimeout: 30,
    development: false,
    fetch: (request, server) =>
      handle(request, server.requestIP(request)?.address ?? ""),
  });
}
