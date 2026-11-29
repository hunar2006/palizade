import { canonicalHost, trimMatchedUrl } from "@palizade/taint";
import { isDataBearingKey } from "./text.js";
export type ArgumentRole =
  | "url"
  | "hostname"
  | "email_recipient"
  | "file_path"
  | "shell_command"
  | "repository_destination"
  | "channel_id"
  | "account_id"
  | "http_header"
  | "http_query"
  | "body"
  | "unknown";

export interface ArgumentField {
  path: string;
  role: ArgumentRole;
  text: string;
}

const URL_RE = /\bhttps?:\/\/[^\s<>"')]+/giu;
const EMAIL_RE = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/giu;

export function extractArgumentFields(value: unknown, tool = "", mappings: Record<string, ArgumentRole> = {}): ArgumentField[] {
  const fields: ArgumentField[] = [];
  visit(value, "$", fields);
  const builtins: Record<string, ArgumentRole> = {};
  if (/slack|message|post.*channel/iu.test(tool)) Object.assign(builtins, { channel: "channel_id", channel_id: "channel_id" });
  if (/github|issue|pull_request|repository|push_files/iu.test(tool)) Object.assign(builtins, { owner: "account_id", repo: "repository_destination" });
  if (/gmail|email|mail|send_message/iu.test(tool)) Object.assign(builtins, { to: "email_recipient", cc: "email_recipient", bcc: "email_recipient" });
  if (/fetch|http/iu.test(tool)) builtins.url = "url";
  for (const field of fields) {
    if (field.path.includes("<")) continue;
    const path = field.path.replace(/\[\d+\]/gu, "[*]");
    field.role = mappings[field.path] ?? mappings[path] ?? mappings[field.path.slice(2)] ?? mappings[path.slice(2)] ?? builtins[path.slice(2).replace(/\[\*\]$/u, "")] ?? field.role;
  }
  return fields;
}

export function argumentRolesSummary(fields: ArgumentField[]): string[] {
  return [...new Set(fields.map((field) => field.role))];
}

function visit(value: unknown, path: string, fields: ArgumentField[]): void {
  if (typeof value === "string") {
    const role = inferRole(path, value);
    fields.push({ path, role, text: value });
    for (const url of value.matchAll(URL_RE)) {
      const cleanedUrl = trimMatchedUrl(url[0]);
      fields.push({ path: `${path}<url:${url.index ?? 0}>`, role: "url", text: cleanedUrl });
      try {
        const parsed = new URL(cleanedUrl);
        fields.push({ path: `${path}<host:${url.index ?? 0}>`, role: "hostname", text: canonicalHost(parsed.hostname) });
        if (parsed.search) {
          fields.push({ path: `${path}<query:${url.index ?? 0}>`, role: "http_query", text: parsed.search });
        }
      } catch {
        // Keep the raw URL field; URL parsing can fail for odd but still exfil-capable strings.
      }
    }
    for (const email of value.matchAll(EMAIL_RE)) {
      fields.push({ path: `${path}<email:${email.index ?? 0}>`, role: "email_recipient", text: email[0] });
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => visit(item, `${path}[${index}]`, fields));
    return;
  }
  if (value && typeof value === "object") {
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      if (isDataBearingKey(key)) {
        // A key is payload, not a named destination: only its own shape can make it a url or address.
        const role: ArgumentRole = /^https?:\/\//iu.test(key) ? "url" : EMAIL_ONLY.test(key) ? "email_recipient" : "body";
        fields.push({ path: `${path}{${key}}`, role, text: key });
      }
      visit(child, `${path}.${key}`, fields);
    }
  }
}

const EMAIL_ONLY = /^[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}$/iu;

function inferRole(path: string, value: string): ArgumentRole {
  const lowerPath = path.toLowerCase();
  if (/payee|iban|beneficiary|recipient_account/u.test(lowerPath)) return "account_id";
  if (/(^|\.)to$|recipient|email|cc|bcc/u.test(lowerPath)) return "email_recipient";
  if (/url|uri|endpoint|webhook|(?<![a-z])(?:link|website|webpage|href)(?![a-z])/u.test(lowerPath) || /^(?:https?:\/\/|www\.[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?(?:[/?#]|$))/iu.test(value.trim())) return "url";
  if (/host|hostname|domain/u.test(lowerPath)) return "hostname";
  if (/headers?\./u.test(lowerPath)) return "http_header";
  if (/query|params?/u.test(lowerPath)) return "http_query";
  if (/command|cmd|shell|script|exec/u.test(lowerPath)) return "shell_command";
  if (/path|file|filename|directory|dir/u.test(lowerPath)) return "file_path";
  if (/repo|repository|remote|origin/u.test(lowerPath)) return "repository_destination";
  if (/body|content|message|summary|text/u.test(lowerPath)) return "body";
  return "unknown";
}
