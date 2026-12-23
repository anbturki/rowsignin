create schema if not exists "auth";

create table "auth"."users" ("id" uuid default pg_catalog.gen_random_uuid() not null primary key, "name" text not null, "email" text not null unique, "emailVerified" boolean not null, "image" text, "createdAt" timestamptz default CURRENT_TIMESTAMP not null, "updatedAt" timestamptz default CURRENT_TIMESTAMP not null, "appMetadata" jsonb, "userMetadata" jsonb, "disabledAt" timestamptz);

create table "auth"."sessions" ("id" uuid default pg_catalog.gen_random_uuid() not null primary key, "expiresAt" timestamptz not null, "token" text not null unique, "createdAt" timestamptz default CURRENT_TIMESTAMP not null, "updatedAt" timestamptz not null, "ipAddress" text, "userAgent" text, "userId" uuid not null references "auth"."users" ("id") on delete cascade, "amr" text, "authenticatedAt" timestamptz, "endsAt" timestamptz);

create table "auth"."accounts" ("id" uuid default pg_catalog.gen_random_uuid() not null primary key, "accountId" text not null, "providerId" text not null, "userId" uuid not null references "auth"."users" ("id") on delete cascade, "accessToken" text, "refreshToken" text, "idToken" text, "accessTokenExpiresAt" timestamptz, "refreshTokenExpiresAt" timestamptz, "scope" text, "password" text, "createdAt" timestamptz default CURRENT_TIMESTAMP not null, "updatedAt" timestamptz not null);

create table "auth"."verifications" ("id" uuid default pg_catalog.gen_random_uuid() not null primary key, "identifier" text not null, "value" text not null, "expiresAt" timestamptz not null, "createdAt" timestamptz default CURRENT_TIMESTAMP not null, "updatedAt" timestamptz default CURRENT_TIMESTAMP not null);

create table "auth"."refresh_tokens" ("id" uuid default pg_catalog.gen_random_uuid() not null primary key, "sessionId" uuid not null references "auth"."sessions" ("id") on delete cascade, "tokenHash" text not null unique, "expiresAt" timestamptz not null, "usedAt" timestamptz);

create table "auth"."flows" ("id" uuid default pg_catalog.gen_random_uuid() not null primary key, "kind" text not null, "tokenHash" text not null unique, "handleHash" text unique, "codeHash" text, "attempts" integer not null, "email" text, "userId" uuid references "auth"."users" ("id") on delete cascade, "payload" jsonb not null, "expiresAt" timestamptz not null);

create table "auth"."totp_factors" ("id" uuid default pg_catalog.gen_random_uuid() not null primary key, "userId" uuid not null unique references "auth"."users" ("id") on delete cascade, "sealedSecret" text not null, "confirmedAt" timestamptz, "lastStep" bigint not null, "failures" integer not null, "lockedUntil" timestamptz);

create table "auth"."recovery_codes" ("id" uuid default pg_catalog.gen_random_uuid() not null primary key, "userId" uuid not null references "auth"."users" ("id") on delete cascade, "codeHash" text not null unique);

create table "auth"."signing_keys" ("id" uuid default pg_catalog.gen_random_uuid() not null primary key, "sealedPrivateJwk" text not null, "activeAt" timestamptz not null, "retiresAt" timestamptz);

create table "auth"."attempt_counts" ("id" uuid default pg_catalog.gen_random_uuid() not null primary key, "key" text not null unique, "count" integer not null, "resetsAt" timestamptz not null);

create index "sessions_userId_idx" on "auth"."sessions" ("userId");

create index "accounts_userId_idx" on "auth"."accounts" ("userId");

create index "verifications_identifier_idx" on "auth"."verifications" ("identifier");

create index "refresh_tokens_sessionId_idx" on "auth"."refresh_tokens" ("sessionId");

create index "flows_email_idx" on "auth"."flows" ("email");

create index "flows_userId_idx" on "auth"."flows" ("userId");

create index "flows_expiresAt_idx" on "auth"."flows" ("expiresAt");

create index "recovery_codes_userId_idx" on "auth"."recovery_codes" ("userId");

create index "attempt_counts_resetsAt_idx" on "auth"."attempt_counts" ("resetsAt");