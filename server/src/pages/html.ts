const ESCAPES: Readonly<Record<string, string>> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

/** Markup that is already escaped. Only `html` makes one. */
export class Html {
  constructor(readonly markup: string) {}
}

export type HtmlValue = Html | string | undefined | readonly HtmlValue[];

function markupOf(value: HtmlValue): string {
  if (value === undefined) return "";
  if (value instanceof Html) return value.markup;
  if (typeof value === "string") {
    return value.replace(/[&<>"']/g, (found) => ESCAPES[found] ?? "");
  }
  return value.map(markupOf).join("");
}

/** Escapes every value put into the template. */
export function html(
  strings: TemplateStringsArray,
  ...values: readonly HtmlValue[]
): Html {
  const parts = strings.map((part, index) => part + markupOf(values[index]));
  return new Html(parts.join(""));
}
