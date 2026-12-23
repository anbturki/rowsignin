import { API_PATH } from "../constants";
import { webOriginsOf } from "../security/redirects";
import type { Settings } from "../settings";

const PREFLIGHT_SECONDS = "600";

/** Browser apps may call the API from the origins the settings name, and from those they are redirected back to. No cookie is ever read there. */
export function createCors(settings: Settings) {
  const allowed = new Set([
    ...settings.ALLOWED_ORIGINS,
    ...webOriginsOf(settings.REDIRECT_URLS),
  ]);
  const isOpen = (path: string) =>
    path.startsWith(`${API_PATH}/`) && !path.startsWith(`${API_PATH}/admin/`);

  function apply(request: Request, path: string, response: Response): Response {
    if (!isOpen(path) || response.headers.has("access-control-allow-origin")) {
      return response;
    }
    response.headers.append("vary", "origin");
    const origin = request.headers.get("origin") ?? "";
    if (allowed.has(origin)) {
      response.headers.set("access-control-allow-origin", origin);
      response.headers.set("access-control-expose-headers", "retry-after");
    }
    return response;
  }

  function preflight(request: Request, path: string): Response {
    const response = new Response(null, {
      status: 204,
      headers: {
        "access-control-allow-methods": "GET, POST, PATCH",
        "access-control-allow-headers": "authorization, content-type",
        "access-control-max-age": PREFLIGHT_SECONDS,
      },
    });
    return apply(request, path, response);
  }

  return { apply, preflight };
}
