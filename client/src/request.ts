import { ERROR_CODES, type ErrorCode } from "./error-codes.js";

/** A refusal from the server, or `network_error` when it could not be reached. */
export class SignInError extends Error {
  override readonly name = "SignInError";

  constructor(
    readonly code: ErrorCode | "network_error" | "unknown",
    message: string,
    readonly status: number,
    options?: ErrorOptions,
  ) {
    super(message, options);
  }
}

export interface ServerCall {
  readonly method?: "GET" | "POST" | "PATCH" | "DELETE";
  readonly path: string;
  readonly body?: unknown;
  readonly bearer?: string;
}

const isErrorCode = (code: unknown): code is ErrorCode =>
  ERROR_CODES.some((known) => known === code);

async function errorOf(response: Response): Promise<SignInError> {
  const problem = (await response.json().catch(() => ({}))) as {
    readonly code?: unknown;
    readonly detail?: unknown;
  };
  const code = isErrorCode(problem.code) ? problem.code : "unknown";
  const detail =
    typeof problem.detail === "string"
      ? problem.detail
      : `The server answered ${response.status}.`;
  return new SignInError(code, detail, response.status);
}

/** A `fetch`, as this client calls it. */
export type Fetch = (url: string, init: RequestInit) => Promise<Response>;

/** `Answer` is what the server documents for the path. */
export type Send = <Answer>(call: ServerCall) => Promise<Answer>;

export function createSend(
  url: string,
  send: Fetch = (...request) => fetch(...request),
): Send {
  const base = `${url.replace(/\/+$/, "")}/auth/v1`;
  return async <Answer>(call: ServerCall) => {
    const headers: Record<string, string> = {};
    if (call.bearer !== undefined) {
      headers.authorization = `Bearer ${call.bearer}`;
    }
    if (call.body !== undefined) headers["content-type"] = "application/json";
    const response = await send(base + call.path, {
      method: call.method ?? "GET",
      headers,
      body: call.body === undefined ? undefined : JSON.stringify(call.body),
      credentials: "omit",
    }).catch((cause) => {
      const message = "The sign-in server could not be reached.";
      throw new SignInError("network_error", message, 0, { cause });
    });
    if (!response.ok) throw await errorOf(response);
    if (response.status === 204) return undefined as Answer;
    return (await response.json()) as Answer;
  };
}
