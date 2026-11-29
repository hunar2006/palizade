import { closeSync, existsSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { parseYamlWithSchema } from "@palizade/policy";
import { canonicalEmail, canonicalHost } from "@palizade/taint";
import YAML from "yaml";
import { z } from "zod";
import type { ArgumentField } from "./arguments.js";
import type { PalizadeConfig } from "./config.js";

const learnedSchema = z.object({ hosts: z.array(z.string()).default([]), emails: z.array(z.string()).default([]), destinations: z.array(z.string()).default([]) }).strict();
const maxLearnedBytes = 1024 * 1024;

const BARE_WWW_URL_RE = /^www\./iu;

/** Parses an explicit http(s) URL or a bare scheme-less `www.` URL into a URL object. */
export function parseUrlWithOptionalWwwScheme(raw: string): URL | undefined {
  const trimmed = raw.trim();
  const explicit = URL.parse(trimmed);
  if (explicit?.hostname && (explicit.protocol === "http:" || explicit.protocol === "https:")) return explicit;
  const bare = BARE_WWW_URL_RE.test(trimmed) ? URL.parse(`http://${trimmed}`) : null;
  return bare?.hostname ? bare : undefined;
}

export function destinationEntries(fields: ArgumentField[]): string[] {
  return [...new Set(fields.flatMap((field) => {
    if (field.role === "url" || field.role === "hostname") {
      // Bare links are checked for lookalikes, but still require an explicit scheme for host allowlisting.
      const host = canonicalHost(field.role === "url" ? URL.parse(field.text)?.hostname ?? "" : field.text);
      return [host ? `host:${host}` : `invalid:${field.text}`];
    }
    if (field.role === "email_recipient") return [`email:${canonicalEmail(field.text)}`];
    if (["repository_destination", "account_id", "channel_id"].includes(field.role)) return [`${field.role}:${field.text}`];
    return [];
  }))];
}

export class LearnedEgress {
  private lastGood: z.infer<typeof learnedSchema>;
  private readonly sealed: boolean;

  /** With `onInvalid`, a file that stops validating keeps the last valid version and reports the error; without it, an invalid file throws (fail closed). */
  constructor(readonly path: string, private readonly onInvalid?: (error: unknown) => void, sealedBytes?: Buffer | null) {
    this.sealed = sealedBytes !== undefined;
    this.lastGood = sealedBytes === undefined ? this.read() : this.parse(sealedBytes);
  }

  allowlist(configured: PalizadeConfig["egress"]["allowlist"]): PalizadeConfig["egress"]["allowlist"] {
    const learned = this.current();
    return { hosts: [...configured.hosts, ...learned.hosts], emails: [...configured.emails, ...learned.emails], destinations: [...configured.destinations, ...learned.destinations] };
  }

  /** Re-reads the file now, so a bad edit is reported when it happens rather than on the next sink call. */
  validate(): void {
    this.current();
  }

  private current(): z.infer<typeof learnedSchema> {
    if (this.sealed) return this.lastGood;
    try {
      this.lastGood = this.read();
    } catch (error) {
      if (!this.onInvalid) throw error;
      this.onInvalid(error);
    }
    return this.lastGood;
  }

  /** The learned file's own entries, without the configured allowlist. */
  entries(): z.infer<typeof learnedSchema> {
    return this.sealed ? structuredClone(this.lastGood) : this.current();
  }

  remember(destinations: string[]): void {
    this.update((learned) => {
      for (const entry of destinations) {
        const [key, value] = learnedSlot(entry);
        if (entry.startsWith("invalid:") || !value) throw new Error("Invalid egress destination");
        if (!learned[key].includes(value)) learned[key].push(value);
      }
    });
  }

  /** Removes entries; returns how many were present. */
  forget(destinations: string[]): number {
    let removed = 0;
    this.update((learned) => {
      for (const entry of destinations) {
        const [key, value] = learnedSlot(entry);
        const before = learned[key].length;
        learned[key] = learned[key].filter((existing) => existing !== value);
        removed += before - learned[key].length;
      }
    });
    return removed;
  }

  private update(change: (learned: z.infer<typeof learnedSchema>) => void): void {
    if (this.sealed) throw new Error("The sealed learned allowlist is read only.");
    const lock = `${this.path}.lock`;
    const fd = openSync(lock, "wx", 0o600);
    const temporary = `${this.path}.${randomUUID()}.tmp`;
    try {
      const learned = this.read();
      change(learned);
      writeFileSync(temporary, YAML.stringify(learned), { mode: 0o600 });
      renameSync(temporary, this.path);
    } finally {
      closeSync(fd);
      unlinkSync(lock);
      if (existsSync(temporary)) unlinkSync(temporary);
    }
  }

  private read(): z.infer<typeof learnedSchema> {
    if (!existsSync(this.path)) return this.parse(null);
    if (statSync(this.path).size > maxLearnedBytes) throw new Error("Learned allowlist exceeds size limit");
    return this.parse(readFileSync(this.path));
  }

  private parse(bytes: Buffer | null): z.infer<typeof learnedSchema> {
    if (bytes === null) return learnedSchema.parse({});
    if (bytes.length > maxLearnedBytes) throw new Error("Learned allowlist exceeds size limit");
    return parseYamlWithSchema(learnedSchema, bytes.toString("utf8"), this.path);
  }
}

function learnedSlot(entry: string): ["hosts" | "emails" | "destinations", string] {
  if (entry.startsWith("host:")) return ["hosts", canonicalHost(entry.slice(5))];
  if (entry.startsWith("email:")) return ["emails", canonicalEmail(entry.slice(6))];
  return ["destinations", entry];
}

export function destinationsAllowed(entries: string[], allowlist: PalizadeConfig["egress"]["allowlist"]): boolean {
  return entries.every((entry) => {
    if (entry.startsWith("host:")) {
      const host = entry.slice(5);
      return Boolean(host) && allowlist.hosts.some((value) => value === "*" || (value.startsWith("*.") ? host.endsWith(`.${canonicalHost(value.slice(2))}`) : canonicalHost(value) === host));
    }
    if (entry.startsWith("email:")) return allowlist.emails.some((configured) => {
      const value = configured.trim().toLowerCase();
      const email = entry.slice(6);
      if (value === "*") return true;
      const domainPattern = value.startsWith("*@") ? value.slice(2) : value.startsWith("@") ? value.slice(1) : undefined;
      if (domainPattern !== undefined) return email.slice(email.lastIndexOf("@") + 1) === canonicalHost(domainPattern);
      return canonicalEmail(value) === email;
    });
    return allowlist.destinations.includes(entry);
  });
}
