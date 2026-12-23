import { z } from "zod";
import {
  API_PATH,
  MAX_BODY_BYTES,
  MAX_EMAIL_LENGTH,
  MAX_PASSWORD_LENGTH,
} from "../constants";
import type { Metadata } from "../database/database";
import { refuse } from "../errors";

const JSON_TYPE = "application/json";
const FORM_TYPE = "application/x-www-form-urlencoded";
const BEARER = /^Bearer (\S+)$/i;

export interface Context {
  readonly request: Request;
  readonly url: URL;
  readonly params: Readonly<Record<string, string>>;
  readonly address: string;
  readonly userAgent: string;
}

/** Trimmed and in lower case, so one mailbox is one account. */
export const emailSchema = z
  .string()
  .max(MAX_EMAIL_LENGTH)
  .transform((email) => email.trim().toLowerCase())
  .pipe(z.email());
/** Long enough for any passphrase, short enough that hashing one costs no more than another. */
export const passwordSchema = z.string().min(1).max(MAX_PASSWORD_LENGTH);
export const codeSchema = z
  .string()
  .max(40)
  .transform((code) => code.replace(/\s/g, ""))
  .pipe(z.string().min(1));
export const tokenSchema = z.string().min(1).max(200);

const typeOf = (request: Request) =>
  request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();

async function textOf(request: Request, type: string): Promise<string> {
  if (typeOf(request) !== type) refuse("bad_request");
  const text = await request.text();
  if (Buffer.byteLength(text) > MAX_BODY_BYTES) refuse("payload_too_large");
  return text;
}

function parse<T extends z.ZodType>(schema: T, value: unknown): z.output<T> {
  const result = schema.safeParse(value);
  if (!result.success) refuse("unprocessable", { cause: result.error });
  return result.data;
}

/** A JSON body only: a page on another site cannot send one without asking first. */
export async function readJson<T extends z.ZodType>(
  request: Request,
  schema: T,
): Promise<z.output<T>> {
  const text = await textOf(request, JSON_TYPE);
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (cause) {
    refuse("bad_request", { cause });
  }
  return parse(schema, value);
}

export async function readForm(
  request: Request,
): Promise<Readonly<Record<string, string>>> {
  return Object.fromEntries(
    new URLSearchParams(await textOf(request, FORM_TYPE)),
  );
}

export function readQuery<T extends z.ZodType>(
  url: URL,
  schema: T,
): z.output<T> {
  return parse(schema, Object.fromEntries(url.searchParams));
}

export function bearerOf(request: Request): string | undefined {
  return BEARER.exec(request.headers.get("authorization") ?? "")?.[1];
}

export function metadataSchema(maxBytes: number) {
  return z
    .record(z.string(), z.json())
    .refine((value) => Buffer.byteLength(JSON.stringify(value)) <= maxBytes)
    .transform((value): Metadata => value);
}

export const isApiPath = (path: string) => path.startsWith(`${API_PATH}/`);
