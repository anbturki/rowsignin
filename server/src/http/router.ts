import type { Context } from "./request";

export const METHODS = ["GET", "POST", "PATCH", "DELETE"] as const;
export type Method = (typeof METHODS)[number];
export type Handler = (context: Context) => Response | Promise<Response>;

export interface Route {
  readonly method: Method;
  readonly path: string;
  readonly handler: Handler;
}

const isParameter = (part: string) => part.startsWith(":");

function matches(route: string[], path: string[]): boolean {
  return (
    route.length === path.length &&
    route.every((part, index) => isParameter(part) || part === path[index])
  );
}

function parametersOf(route: string[], path: string[]): Record<string, string> {
  const pairs = route.flatMap((part, index) =>
    isParameter(part) ? [[part.slice(1), path[index] ?? ""]] : [],
  );
  return Object.fromEntries(pairs);
}

/** The route for a request, with its path parameters as they were sent. */
export function createRouter(routes: readonly Route[]) {
  const split = routes.map((route) => ({
    route,
    parts: route.path.split("/"),
  }));
  return (method: string, path: string) => {
    const parts = path.split("/");
    const found = split.find(
      (one) => one.route.method === method && matches(one.parts, parts),
    );
    if (found === undefined) return undefined;
    return {
      handler: found.route.handler,
      params: parametersOf(found.parts, parts),
    };
  };
}
