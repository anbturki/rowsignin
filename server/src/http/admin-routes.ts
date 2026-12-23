import { z } from "zod";
import { API_PATH, MAX_METADATA_BYTES, MAX_NAME_LENGTH } from "../constants";
import { refuse } from "../errors";
import { isEqual } from "../security/secrets";
import {
  bearerOf,
  type Context,
  emailSchema,
  metadataSchema,
  passwordSchema,
  readJson,
  readQuery,
} from "./request";
import { empty, json } from "./response";
import type { Handler, Route } from "./router";
import type { Services } from "./services";
import { userView } from "./views";

const DEFAULT_PAGE = 50;
const MAX_PAGE = 200;

const name = z.string().trim().max(MAX_NAME_LENGTH);
const metadata = metadataSchema(MAX_METADATA_BYTES);

const listQuery = z.object({
  limit: z.coerce.number().int().min(1).max(MAX_PAGE).default(DEFAULT_PAGE),
  cursor: z.string().max(500).optional(),
  email: emailSchema.optional(),
});
const addBody = z.strictObject({
  email: emailSchema,
  name: name.optional(),
  password: passwordSchema.optional(),
  app_metadata: metadata.optional(),
  user_metadata: metadata.optional(),
});
const changeBody = z.strictObject({
  ...addBody.partial().shape,
  disabled: z.boolean().optional(),
});
const rotateBody = z.strictObject({ revoke: z.boolean().default(false) });

function idOf({ params }: Context): string {
  const id = z.uuid().safeParse(params.id);
  return id.success ? id.data : refuse("user_not_found");
}

/** Behind the secret key, with wrong keys counted per address. */
function guardOf({ settings, limits }: Services) {
  const secretKey = settings.SECRET_KEY;
  return (handler: Handler): Handler =>
    async (context) => {
      const given = bearerOf(context.request);
      const isRight =
        given !== undefined &&
        secretKey !== undefined &&
        isEqual(given, secretKey);
      if (!isRight) {
        await limits.takeSecretKey(context.address);
        refuse("secret_key_required");
      }
      return handler(context);
    };
}

function userRoutes({ administration }: Services): Route[] {
  return [
    {
      method: "GET",
      path: "/users",
      handler: async ({ url }) => {
        const page = await administration.list(readQuery(url, listQuery));
        return json({
          data: page.users.map(userView),
          next_cursor: page.nextCursor,
        });
      },
    },
    {
      method: "POST",
      path: "/users",
      handler: async ({ request }) => {
        const body = await readJson(request, addBody);
        const user = await administration.add({
          email: body.email,
          name: body.name,
          password: body.password,
          appMetadata: body.app_metadata,
          userMetadata: body.user_metadata,
        });
        return json(userView(user), 201);
      },
    },
    {
      method: "GET",
      path: "/users/:id",
      handler: async (context) =>
        json(userView(await administration.get(idOf(context)))),
    },
    {
      method: "PATCH",
      path: "/users/:id",
      handler: async (context) => {
        const body = await readJson(context.request, changeBody);
        const user = await administration.change(idOf(context), {
          email: body.email,
          name: body.name,
          password: body.password,
          appMetadata: body.app_metadata,
          userMetadata: body.user_metadata,
          isDisabled: body.disabled,
        });
        return json(userView(user));
      },
    },
    {
      method: "DELETE",
      path: "/users/:id",
      handler: async (context) => {
        await administration.remove(idOf(context));
        return empty();
      },
    },
  ];
}

function protectionRoutes({ administration }: Services): Route[] {
  return [
    {
      method: "POST",
      path: "/users/:id/sign-out",
      handler: async (context) => {
        await administration.signOut(idOf(context));
        return empty();
      },
    },
    {
      method: "DELETE",
      path: "/users/:id/mfa",
      handler: async (context) => {
        await administration.removeMfa(idOf(context));
        return empty();
      },
    },
    {
      method: "DELETE",
      path: "/users/:id/providers",
      handler: async (context) => {
        await administration.removeProviders(idOf(context));
        return empty();
      },
    },
    {
      method: "POST",
      path: "/keys/rotate",
      handler: async ({ request }) => {
        const { revoke } = await readJson(request, rotateBody);
        await administration.rotateKeys(revoke);
        return empty();
      },
    },
  ];
}

export function adminRoutes(services: Services): Route[] {
  const guard = guardOf(services);
  const routes = [...userRoutes(services), ...protectionRoutes(services)];
  return routes.map((route) => ({
    ...route,
    path: `${API_PATH}/admin${route.path}`,
    handler: guard(route.handler),
  }));
}
