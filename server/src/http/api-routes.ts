import { z } from "zod";
import {
  API_PATH,
  MAX_METADATA_BYTES,
  MAX_NAME_LENGTH,
  SIGN_OUT_SCOPES,
} from "../constants";
import { refuse } from "../errors";
import {
  appRedirectOf,
  redirectFields,
  requiredRedirectOf,
} from "./app-redirect";
import {
  bearerOf,
  type Context,
  codeSchema,
  emailSchema,
  metadataSchema,
  passwordSchema,
  readJson,
  readQuery,
  tokenSchema,
} from "./request";
import { empty, json, redirectTo } from "./response";
import type { Route } from "./router";
import type { Services } from "./services";
import { resultView, tokensView, userView } from "./views";

const name = z.string().trim().max(MAX_NAME_LENGTH);
const verifier = z.string().regex(/^[A-Za-z0-9._~-]{43,128}$/);

const signUpBody = z.object({
  email: emailSchema,
  password: passwordSchema,
  name: name.default(""),
  ...redirectFields,
});
const passwordBody = z.object({ email: emailSchema, password: passwordSchema });
const emailBody = z.object({ email: emailSchema, ...redirectFields });
const codeBody = z.object({ flow: tokenSchema, code: codeSchema });
const mfaBody = z.object({ mfa_token: tokenSchema, code: codeSchema });
const oneCodeBody = z.object({ code: codeSchema });
const tokenBody = z.discriminatedUnion("grant_type", [
  z.object({
    grant_type: z.literal("authorization_code"),
    code: tokenSchema,
    code_verifier: verifier,
  }),
  z.object({
    grant_type: z.literal("refresh_token"),
    refresh_token: tokenSchema,
  }),
]);
const resetBody = z.object({
  flow: tokenSchema,
  code: codeSchema,
  password: passwordSchema,
});
const changePasswordBody = z.object({
  password: passwordSchema,
  current_password: passwordSchema.optional(),
});
const userBody = z.object({
  name: name.optional(),
  user_metadata: metadataSchema(MAX_METADATA_BYTES).optional(),
});
const signOutBody = z.object({
  scope: z.enum(SIGN_OUT_SCOPES).default("session"),
});
const authorizeQuery = z.object({
  provider: z.string().max(50),
  ...redirectFields,
});

const KEY_SET_HEADERS = {
  "cache-control": "public, max-age=300",
  "access-control-allow-origin": "*",
};

function signInRoutes({ signIn, settings }: Services): Route[] {
  const allowed = settings.REDIRECT_URLS;
  return [
    {
      method: "POST",
      path: "/sign-up",
      handler: async (context) => {
        const body = await readJson(context.request, signUpBody);
        const redirect = appRedirectOf(body, allowed);
        const { email, password, name } = body;
        const flow = await signIn.signUp(
          { email, password, name, redirect },
          context,
        );
        return json({ flow }, 202);
      },
    },
    {
      method: "POST",
      path: "/sign-in/password",
      handler: async (context) => {
        const body = await readJson(context.request, passwordBody);
        const { email, password } = body;
        return json(
          resultView(
            await signIn.password(email, password, undefined, context),
          ),
        );
      },
    },
    {
      method: "POST",
      path: "/sign-in/email",
      handler: async (context) => {
        const body = await readJson(context.request, emailBody);
        const redirect = appRedirectOf(body, allowed);
        const flow = await signIn.emailSignIn(body.email, redirect, context);
        return json({ flow }, 202);
      },
    },
    {
      method: "POST",
      path: "/sign-in/code",
      handler: async (context) => {
        const { flow, code } = await readJson(context.request, codeBody);
        return json(resultView(await signIn.code(flow, code, context)));
      },
    },
    {
      method: "POST",
      path: "/sign-in/mfa",
      handler: async (context) => {
        const body = await readJson(context.request, mfaBody);
        const result = await signIn.mfa(body.mfa_token, body.code, context);
        return json(resultView(result));
      },
    },
  ];
}

function tokenRoutes({ signIn, sessions, keys }: Services): Route[] {
  return [
    {
      method: "POST",
      path: "/token",
      handler: async (context) => {
        const body = await readJson(context.request, tokenBody);
        const tokens =
          body.grant_type === "refresh_token"
            ? await sessions.refresh(body.refresh_token)
            : await signIn.exchange(body.code, body.code_verifier, context);
        return json(tokensView(tokens));
      },
    },
    {
      method: "GET",
      path: "/jwks.json",
      handler: async () => {
        const { published } = await keys.read();
        return Response.json(published, { headers: KEY_SET_HEADERS });
      },
    },
  ];
}

function providerRoutes({ providers, settings }: Services): Route[] {
  return [
    {
      method: "GET",
      path: "/authorize",
      handler: async ({ url, request }) => {
        const query = readQuery(url, authorizeQuery);
        const redirect = requiredRedirectOf(query, settings.REDIRECT_URLS);
        const started = await providers.start(
          query.provider,
          redirect,
          request,
        );
        return redirectTo(started.url, started.cookies);
      },
    },
    {
      method: "GET",
      path: "/providers",
      handler: () =>
        json({ data: settings.providers.map(({ id }) => ({ id })) }),
    },
  ];
}

function passwordRoutes({ signIn, settings }: Services): Route[] {
  return [
    {
      method: "POST",
      path: "/password/forgot",
      handler: async (context) => {
        const body = await readJson(context.request, emailBody);
        const redirect = appRedirectOf(body, settings.REDIRECT_URLS);
        const flow = await signIn.forgotPassword(body.email, redirect, context);
        return json({ flow }, 202);
      },
    },
    {
      method: "POST",
      path: "/password/reset",
      handler: async ({ request }) => {
        const { flow, code, password } = await readJson(request, resetBody);
        await signIn.resetByCode(flow, code, password);
        return empty();
      },
    },
  ];
}

const liveReader = (sessions: Services["sessions"]) => (request: Request) =>
  sessions.authenticate(bearerOf(request) ?? refuse("unauthorized"));

function mfaRoutes({ account, sessions }: Services): Route[] {
  const live = liveReader(sessions);
  const codeOf = async ({ request }: Context) =>
    (await readJson(request, oneCodeBody)).code;
  return [
    {
      method: "POST",
      path: "/user/mfa/totp",
      handler: async ({ request }) =>
        json(await account.enrolMfa(await live(request)), 201),
    },
    {
      method: "POST",
      path: "/user/mfa/totp/confirm",
      handler: async (context) => {
        const caller = await live(context.request);
        const confirmed = await account.confirmMfa(
          caller,
          await codeOf(context),
        );
        return json({
          recovery_codes: confirmed.recoveryCodes,
          access_token: confirmed.accessToken,
        });
      },
    },
    {
      method: "POST",
      path: "/user/mfa/totp/remove",
      handler: async (context) => {
        const caller = await live(context.request);
        await account.turnOffMfa(caller, await codeOf(context));
        return empty();
      },
    },
    {
      method: "POST",
      path: "/user/mfa/recovery-codes",
      handler: async (context) => {
        const caller = await live(context.request);
        const codes = await account.renewRecoveryCodes(
          caller,
          await codeOf(context),
        );
        return json({ recovery_codes: codes });
      },
    },
  ];
}

function accountRoutes(services: Services): Route[] {
  const { account, sessions } = services;
  const live = liveReader(sessions);
  return [
    {
      method: "GET",
      path: "/user",
      handler: async ({ request }) =>
        json(userView((await live(request)).user)),
    },
    {
      method: "PATCH",
      path: "/user",
      handler: async ({ request }) => {
        const caller = await live(request);
        const body = await readJson(request, userBody);
        const change = { name: body.name, userMetadata: body.user_metadata };
        return json(userView(await account.change(caller, change)));
      },
    },
    {
      method: "POST",
      path: "/user/password",
      handler: async (context) => {
        const caller = await live(context.request);
        const body = await readJson(context.request, changePasswordBody);
        const { password, current_password: currentPassword } = body;
        await account.changePassword(
          caller,
          { password, currentPassword },
          context,
        );
        return empty();
      },
    },
    {
      method: "POST",
      path: "/sign-out",
      handler: async ({ request }) => {
        const caller = await live(request);
        const { scope } = await readJson(request, signOutBody);
        await account.signOut(caller, scope);
        return empty();
      },
    },
  ];
}

export function apiRoutes(services: Services): Route[] {
  const routes = [
    ...signInRoutes(services),
    ...tokenRoutes(services),
    ...providerRoutes(services),
    ...passwordRoutes(services),
    ...accountRoutes(services),
    ...mfaRoutes(services),
  ];
  return routes.map((route) => ({ ...route, path: API_PATH + route.path }));
}
