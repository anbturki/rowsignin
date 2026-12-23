import { type Html, html } from "../pages/html";
import type { Email } from "./mailer";

interface Message {
  readonly to: string;
  readonly subject: string;
  readonly intro: string;
  readonly action?: { readonly label: string; readonly url: string };
  readonly code?: string;
  readonly closing: string;
}

function textOf(message: Message): string {
  const lines = [message.intro];
  if (message.action)
    lines.push(`${message.action.label}: ${message.action.url}`);
  if (message.code) lines.push(`Code: ${message.code}`);
  lines.push(message.closing);
  return `${lines.join("\n\n")}\n`;
}

function bodyOf(message: Message): Html {
  const { action, code } = message;
  const button =
    action &&
    html`<p><a href="${action.url}" style="display:inline-block;padding:10px 16px;border-radius:6px;background:#1f2937;color:#ffffff;text-decoration:none">${action.label}</a></p>`;
  const codeLine =
    code &&
    html`<p>Code: <strong style="font-size:20px;letter-spacing:2px">${code}</strong></p>`;
  return html`<!doctype html>
<html lang="en">
<body style="font-family:system-ui,sans-serif;font-size:15px;line-height:1.5">
<p>${message.intro}</p>
${button}
${codeLine}
<p>${message.closing}</p>
</body>
</html>`;
}

function emailOf(message: Message): Email {
  return {
    to: message.to,
    subject: message.subject,
    text: textOf(message),
    html: bodyOf(message).markup,
  };
}

const IGNORE = "If you did not ask for this, ignore this email.";

export interface MessageLinks {
  readonly to: string;
  readonly code: string;
  readonly url?: string;
}

/** One place for every email the server sends. */
export class Messages {
  constructor(private readonly appName: string) {}

  signUp({ to, code, url }: MessageLinks): Email {
    return emailOf({
      to,
      subject: `Confirm your email for ${this.appName}`,
      intro: `Confirm this address to finish creating your ${this.appName} account.`,
      action: url === undefined ? undefined : { label: "Confirm email", url },
      code,
      closing: `The link and code work once, for one hour. If you did not create this account, do not confirm it.`,
    });
  }

  signIn({ to, code, url }: MessageLinks): Email {
    return emailOf({
      to,
      subject: `Sign in to ${this.appName}`,
      intro: `Use this to sign in to ${this.appName}.`,
      action: url === undefined ? undefined : { label: "Sign in", url },
      code,
      closing: `It works once, for 15 minutes. Do not share the code with anyone. ${IGNORE}`,
    });
  }

  passwordReset({ to, code, url }: MessageLinks): Email {
    return emailOf({
      to,
      subject: `Reset your ${this.appName} password`,
      intro: `Choose a new password for your ${this.appName} account.`,
      action: url === undefined ? undefined : { label: "Reset password", url },
      code,
      closing: `The link and code work once, for 30 minutes. ${IGNORE}`,
    });
  }

  alreadyRegistered(to: string): Email {
    return emailOf({
      to,
      subject: `You already have a ${this.appName} account`,
      intro: `Someone tried to create a ${this.appName} account with this address, which already has one.`,
      closing:
        "If it was you, sign in, or reset your password if you forgot it. If not, there is nothing to do.",
    });
  }

  passwordChanged(to: string): Email {
    return emailOf({
      to,
      subject: `Your ${this.appName} password was changed`,
      intro: `The password of your ${this.appName} account was just changed.`,
      closing: "If it was not you, reset your password now.",
    });
  }

  providerLinked(to: string, provider: string): Email {
    return emailOf({
      to,
      subject: `${provider} can now sign in to your ${this.appName} account`,
      intro: `Someone signed in to your ${this.appName} account with ${provider} for the first time. It works from now on.`,
      closing: `If it was not you, someone else has your address at ${provider}. Secure your mailbox, then contact ${this.appName}.`,
    });
  }

  mfaChanged(to: string, isOn: boolean): Email {
    const state = isOn ? "turned on" : "turned off";
    return emailOf({
      to,
      subject: `Two-step sign-in was ${state} for ${this.appName}`,
      intro: `Two-step sign-in was just ${state} for your ${this.appName} account.`,
      closing: "If it was not you, reset your password now.",
    });
  }
}
