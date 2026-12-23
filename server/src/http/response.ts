import { AppError } from "../errors";

/** For every answer. Pages add their own policy on top. */
const COMMON_HEADERS = {
  "cache-control": "no-store",
  "referrer-policy": "same-origin",
  "x-content-type-options": "nosniff",
} as const;

export function json(value: unknown, status = 200): Response {
  return Response.json(value, { status, headers: COMMON_HEADERS });
}

export function empty(): Response {
  return new Response(null, { status: 204, headers: COMMON_HEADERS });
}

export function redirectTo(
  url: string,
  cookies: readonly string[] = [],
): Response {
  const headers = new Headers({ ...COMMON_HEADERS, location: url });
  for (const cookie of cookies) headers.append("set-cookie", cookie);
  return new Response(null, { status: 303, headers });
}

/** RFC 9457. */
export function problem(error: AppError, requestId: string): Response {
  const response = Response.json(
    {
      type: "about:blank",
      status: error.status,
      code: error.code,
      detail: error.message,
      request_id: requestId,
    },
    {
      status: error.status,
      headers: {
        ...COMMON_HEADERS,
        "content-type": "application/problem+json",
      },
    },
  );
  if (error.retryAfterSeconds !== undefined) {
    response.headers.set("retry-after", String(error.retryAfterSeconds));
  }
  return response;
}

export const asAppError = (error: unknown) =>
  error instanceof AppError
    ? error
    : new AppError("internal", { cause: error });
