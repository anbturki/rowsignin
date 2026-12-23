import nodemailer from "nodemailer";
import type { Logger } from "../logger";

const TRY_AFTER_MS = [0, 2_000, 10_000] as const;
const TIMEOUT_MS = 10_000;

export interface Email {
  readonly to: string;
  readonly subject: string;
  readonly text: string;
  readonly html: string;
}

export interface MailerOptions {
  readonly url: string;
  readonly from: string;
  readonly allowPlaintext: boolean;
  readonly logger: Logger;
}

export class Mailer {
  readonly #transport;
  readonly #sending = new Set<Promise<void>>();

  constructor(private readonly options: MailerOptions) {
    this.#transport = nodemailer.createTransport({
      url: options.url,
      pool: true,
      requireTLS: !options.allowPlaintext,
      connectionTimeout: TIMEOUT_MS,
      greetingTimeout: TIMEOUT_MS,
      socketTimeout: TIMEOUT_MS,
      disableFileAccess: true,
      disableUrlAccess: true,
    });
  }

  /** Returns at once: an answer that waited for the mail server would tell which addresses have an account. */
  send(email: Email): void {
    const sending = this.#deliver(email).finally(() =>
      this.#sending.delete(sending),
    );
    this.#sending.add(sending);
  }

  async #deliver(email: Email): Promise<void> {
    for (const waitMs of TRY_AFTER_MS) {
      await Bun.sleep(waitMs);
      try {
        await this.#transport.sendMail({
          ...email,
          from: this.options.from,
          to: { name: "", address: email.to },
        });
        return;
      } catch (error) {
        const reason = error instanceof Error ? error.message : "unknown";
        this.options.logger.warn({ reason }, "an email was not accepted");
      }
    }
    this.options.logger.error("an email could not be sent and was dropped");
  }

  async close(): Promise<void> {
    await Promise.all(this.#sending);
    this.#transport.close();
  }
}
