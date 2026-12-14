import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { createSecretKey, randomBytes, type KeyObject } from "node:crypto";
import { canonicalDestinationUrl, canonicalFieldDestinations, extractAtomicTokens, extractDestinationObservables, extractIdentifiers, hammingDistanceHex, isMatchableToken, isSubstringsTruncated, makeSensitiveFragments, makeSubstrings, normalizeText, simhash } from "./fingerprint.js";
import { canonicalHost } from "./unicode.js";
import { hmacSha256Hex, newTaintId, sha256 } from "./hash.js";
import { emptySession, type SessionState } from "./session.js";
import type { AddTaintInput, TaintClass, TaintFingerprint, TaintMatch, TaintMatchOptions, TaintRecord, TaintScope, TaintStore, TemporalTaintConfig } from "./types.js";

type SqliteDatabase = {
  exec(sql: string): void;
  prepare(sql: string): {
    run(...args: unknown[]): void;
    all(...args: unknown[]): unknown[];
    get(...args: unknown[]): unknown;
  };
  close(): void;
};

interface TaintRow {
  id: string;
  profile_id?: string;
  scope_id?: string;
  run_id?: string | null;
  session_id: string;
  source_server: string;
  source_tool: string;
  trust: "trusted" | "semi" | "untrusted";
  created_at: string;
  expires_at?: string | null;
  payload_hash: string;
  detector_score: number;
  labels_json: string;
  classes_json?: string | null;
  fingerprint_json: string;
  persistent?: number;
  provenance_json?: string | null;
}

interface TemporalRow {
  session_id: string;
  source_taint_ids_json: string;
  expires_at: number;
  remaining_turns: number;
}

export interface SqliteTaintStoreOptions {
  scope?: TaintScope;
  profileId?: string;
  runId?: string;
  keyPath?: string;
  ttlMs?: number;
  sessionScope?: "client" | "listener";
}

export class SqliteTaintStore implements TaintStore {
  private readonly db: SqliteDatabase;
  private readonly scope: TaintScope;
  private readonly profileId: string;
  private readonly runId: string | undefined;
  private readonly ttlMs: number;
  private readonly sessionScope: SqliteTaintStoreOptions["sessionScope"];
  private readonly hmacKey: KeyObject;

  constructor(private readonly path: string, options: SqliteTaintStoreOptions = {}) {
    this.scope = options.scope ?? "profile";
    this.profileId = options.profileId ?? "default";
    this.runId = options.runId;
    this.ttlMs = options.ttlMs ?? 86_400_000;
    this.sessionScope = options.sessionScope;
    mkdirSync(dirname(path), { recursive: true });
    this.hmacKey = loadOrCreateHmacKey(options.keyPath ?? resolve(dirname(path), "taint.key"));
    const sqlite = requireNodeSqlite();
    this.db = new sqlite.DatabaseSync(path);
    this.db.exec(`
      pragma busy_timeout = 5000;
      create table if not exists taint_records (
        id text primary key,
        profile_id text,
        scope_id text,
        run_id text,
        session_id text not null,
        source_server text not null,
        source_tool text not null,
        trust text not null,
        created_at text not null,
        expires_at text,
        payload_hash text not null,
        detector_score real not null,
        labels_json text not null,
        classes_json text,
        fingerprint_json text not null,
        persistent integer not null default 0,
        provenance_json text
      );
      create index if not exists idx_taint_session on taint_records(session_id);
      create table if not exists temporal_taint (
        session_id text primary key,
        source_taint_ids_json text not null,
        expires_at integer not null,
        remaining_turns integer not null
      );
      create index if not exists idx_temporal_expires on temporal_taint(expires_at);
      create table if not exists session_state (scope_id text primary key, state_json text not null);
      create table if not exists user_statements (scope_id text not null, key text not null, expires_at integer not null, primary key (scope_id, key));
    `);
    this.ensureColumn("taint_records", "profile_id", "text");
    this.ensureColumn("taint_records", "scope_id", "text");
    this.ensureColumn("taint_records", "run_id", "text");
    this.ensureColumn("taint_records", "expires_at", "text");
    this.ensureColumn("taint_records", "classes_json", "text");
    this.ensureColumn("taint_records", "persistent", "integer not null default 0");
    this.ensureColumn("taint_records", "provenance_json", "text");
    this.db.exec(`
      create index if not exists idx_taint_scope on taint_records(scope_id);
      create index if not exists idx_taint_expires on taint_records(expires_at);
      create index if not exists idx_taint_created on taint_records(created_at);
    `);
  }

  add(input: AddTaintInput): TaintRecord {
    const createdAt = new Date();
    const expiresAt = new Date(createdAt.getTime() + this.ttlMs);
    const scopeId = this.scopeId(input.sessionId);
    const record: TaintRecord = {
      id: newTaintId(),
      profileId: this.profileId,
      scopeId,
      runId: this.runId,
      sessionId: input.sessionId,
      sourceServer: input.sourceServer,
      sourceTool: input.sourceTool,
      trust: input.trust,
      createdAt: createdAt.toISOString(),
      expiresAt: input.persistent ? undefined : expiresAt.toISOString(),
      payloadHash: sha256(input.text),
      persistent: input.persistent ?? false,
      provenanceIds: input.provenanceIds ?? [],
      detectorScore: input.detectorScore,
      labels: [...input.labels],
      classes: normalizeClasses(input.classes),
      fingerprint: {
        ...(input.destinationOnly ? { normalized: "", fragmentLength: 0, substrings: [], tokens: [], simhash: "" } :
          makeProtectedFingerprint(input.text, this.hmacKey, input.classes?.includes("sensitive"))),
        identifiers: input.destinationOnly || input.identifiers === false ? [] : extractIdentifiers(input.text, true).map((identifier) => hmacSha256Hex(this.hmacKey, identifier)),
        destinationTokens: (input.destinations ?? extractDestinationObservables(input.text, input.destinationOnly)).map((token) => this.destinationKey(token))
      }
    };
    this.db.prepare(
      `insert into taint_records
       (id, profile_id, scope_id, run_id, session_id, source_server, source_tool, trust, created_at, expires_at, payload_hash, detector_score, labels_json, classes_json, fingerprint_json, persistent, provenance_json)
       values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      record.id,
      record.profileId,
      record.scopeId,
      record.runId ?? null,
      record.sessionId,
      record.sourceServer,
      record.sourceTool,
      record.trust,
      record.createdAt,
      record.expiresAt ?? null,
      record.payloadHash,
      record.detectorScore,
      JSON.stringify(record.labels),
      JSON.stringify(record.classes),
      JSON.stringify(record.fingerprint),
      record.persistent ? 1 : 0,
      JSON.stringify(record.provenanceIds)
    );
    return record;
  }

  destinationKey(text: string): string { return hmacSha256Hex(this.hmacKey, text); }

  // Stored as keyed hashes, like fingerprints, so the database never holds the typed values.
  addUserStatements(sessionId: string, canonicals: string[], ttlMs: number): void {
    if (canonicals.length === 0) return;
    // Wrapped servers cannot see the client's session id, so a prompt hook also records under the taint scope they read.
    const scopeIds = new Set([this.statementKey(sessionId), ...(this.sessionScope === "client" ? [this.scopeId(sessionId)] : [])]);
    const now = Date.now();
    const insert = this.db.prepare("insert into user_statements (scope_id, key, expires_at) values (?, ?, ?) on conflict(scope_id, key) do update set expires_at = excluded.expires_at");
    this.db.exec("begin immediate");
    try {
      this.db.prepare("delete from user_statements where expires_at <= ?").run(now);
      for (const scopeId of scopeIds) for (const canonical of canonicals) insert.run(scopeId, this.destinationKey(`user:${canonical}`), now + ttlMs);
      this.db.exec("commit");
    } catch (error) { this.db.exec("rollback"); throw error; }
  }

  verbatimToken(sessionId: string, value: string): TaintMatch | undefined {
    this.pruneExpired();
    const wanted = new Set(["", ".", ",", ";", ":", "!", "?"].map((suffix) => hmacSha256Hex(this.hmacKey, canonicalizeToken(value + suffix))));
    const destination = this.destinationKey(canonicalDestinationUrl(value)?.toString() ?? normalizeText(value));
    for (const record of this.recordsForScope(sessionId)) {
      if (!record.classes.includes("untrusted")) continue;
      const token = record.fingerprint.tokens.find((candidate) => wanted.has(candidate)) ??
        record.fingerprint.destinationTokens?.find((candidate) => destination === candidate);
      if (token) return { taintId: record.id, reason: "token", token, classes: record.classes };
    }
    return undefined;
  }

  statedValues(sessionId: string): ((canonical: string) => boolean) | undefined {
    const rows = this.db.prepare("select key from user_statements where scope_id = ? and expires_at > ?").all(this.statementKey(sessionId), Date.now()) as Array<{ key: string }>;
    if (rows.length === 0) return undefined;
    const keys = new Set(rows.map((row) => row.key));
    return (canonical) => keys.has(this.destinationKey(`user:${canonical}`));
  }

  isUserStated(sessionId: string, canonical: string): boolean {
    return this.statedValues(sessionId)?.(canonical) ?? false;
  }

  promotePersistent(id: string): void {
    const record = this.get(id);
    if (!record) throw new Error("Missing taint provenance record");
    this.db.prepare("update taint_records set persistent = 1, expires_at = null, classes_json = ? where id = ?").run(JSON.stringify([...new Set<TaintClass>([...record.classes, "untrusted"])]), id);
  }

  getSession(sessionId: string): SessionState {
    const row = this.db.prepare("select state_json from session_state where scope_id = ?").get(this.sessionKey(sessionId)) as { state_json: string } | undefined;
    return row ? { ...emptySession(), ...JSON.parse(row.state_json) as SessionState } : emptySession();
  }

  updateSession(sessionId: string, update: (state: SessionState) => SessionState): SessionState {
    this.db.exec("begin immediate");
    try {
      const state = update(this.getSession(sessionId));
      this.db.prepare("insert into session_state (scope_id, state_json) values (?, ?) on conflict(scope_id) do update set state_json = excluded.state_json").run(this.sessionKey(sessionId), JSON.stringify(state));
      this.db.exec("commit");
      return state;
    } catch (error) { this.db.exec("rollback"); throw error; }
  }

  private sessionKey(sessionId: string): string {
    if (this.sessionScope) return `client:${JSON.stringify([this.profileId, sessionId])}`;
    if (this.runId) return `session:profile:${this.profileId}:run:${this.runId}`;
    return `session:${this.scopeId(sessionId)}`;
  }

  get(id: string): TaintRecord | undefined {
    const row = this.db.prepare("select * from taint_records where id = ?").get(id) as TaintRow | undefined;
    return row ? rowToRecord(row) : undefined;
  }

  all(): TaintRecord[] {
    return (this.db.prepare("select * from taint_records order by created_at asc").all() as TaintRow[]).map(rowToRecord);
  }

  match(sessionId: string, text: string, options: TaintMatchOptions = {}): TaintMatch[] {
    this.pruneExpired();
    const incoming = makeProtectedFingerprint(text, this.hmacKey, options.sensitiveFragments);
    const sensitiveFragments = new Set(incoming.sensitiveFragments);
    const minNormalizedLength = options.minNormalizedLength ?? 16;
    const incomingFragments = new Set(incoming.fragmentLength >= minNormalizedLength ? incoming.substrings : []);
    const incomingTokens = new Set(incoming.tokens);
    const destinationTokens = options.destinationRole ? new Set(canonicalFieldDestinations(text).map((token) => this.destinationKey(token))) : undefined;
    const fuzzyHammingMax = options.fuzzyHammingMax ?? 7;
    const records = this.recordsForScope(sessionId, options.persistentOnly);
    const incomingIdentifiers = new Set(records.some((record) => record.fingerprint.identifiers?.length)
      ? extractIdentifiers(text).map((identifier) => hmacSha256Hex(this.hmacKey, identifier)) : []);
    const matches: TaintMatch[] = [];

    for (const record of records) {
      if (!matchesClassFilter(record.classes, options.classes)) {
        continue;
      }
      if (options.sensitiveFragments && record.classes.includes("sensitive") && record.fingerprint.sensitiveFragments?.some((fragment) => sensitiveFragments.has(fragment))) {
        matches.push({ taintId: record.id, reason: "substring", classes: record.classes });
        continue;
      }
      const substring = record.fingerprint.substrings.find((candidate) => incomingFragments.has(candidate));
      const exactShort = incoming.fragmentLength >= minNormalizedLength && incoming.fragmentLength < 16 &&
        incoming.normalized === record.fingerprint.normalized;
      if (substring || exactShort) {
        matches.push({ taintId: record.id, reason: "substring", ...(substring ? { token: substring } : {}), classes: record.classes });
        continue;
      }

      const token = record.fingerprint.tokens.find((candidate) => incomingTokens.has(candidate)) ??
        record.fingerprint.identifiers?.find((candidate) => incomingIdentifiers.has(candidate)) ??
        (destinationTokens && (record.fingerprint.destinationTokens ?? record.fingerprint.tokens).find((candidate) => destinationTokens.has(candidate)));
      if (token) {
        matches.push({ taintId: record.id, reason: "token", token, classes: record.classes });
        continue;
      }

      // Keep long inputs comparable to legacy fingerprints that did not store the length.
      if (incoming.fragmentLength >= 32 && (record.fingerprint.fragmentLength ?? 32) >= 32) {
        const distance = hammingDistanceHex(record.fingerprint.simhash, incoming.simhash);
        if (distance <= fuzzyHammingMax) {
          matches.push({ taintId: record.id, reason: "fuzzy", classes: record.classes, score: 1 - distance / 64 });
        }
      }
    }

    for (const temporal of this.activeTemporalRows(sessionId)) {
      for (const taintId of JSON.parse(temporal.source_taint_ids_json) as string[]) {
        const record = this.get(taintId);
        const classes = record?.classes ?? ["untrusted"];
        if (matchesClassFilter(classes, options.classes)) {
          matches.push({ taintId, reason: "temporal", classes });
        }
      }
    }

    return dedupeMatches(matches);
  }

  markTemporal(sessionId: string, sourceTaintIds: string[], config: TemporalTaintConfig): void {
    if (!config.enabled || sourceTaintIds.length === 0) {
      return;
    }
    const ids = JSON.stringify([...new Set(sourceTaintIds)]);
    const expiresAt = Date.now() + config.ttlMs;
    for (const key of this.temporalKeys(sessionId)) {
      this.db.prepare(
        `insert into temporal_taint (session_id, source_taint_ids_json, expires_at, remaining_turns)
         values (?, ?, ?, ?)
         on conflict(session_id) do update set
           source_taint_ids_json = excluded.source_taint_ids_json,
           expires_at = excluded.expires_at,
           remaining_turns = excluded.remaining_turns`
      ).run(key, ids, expiresAt, config.turns);
    }
  }

  consumeTurn(sessionId: string): void {
    for (const row of this.activeTemporalRows(sessionId)) {
      const remaining = row.remaining_turns - 1;
      if (remaining <= 0 || row.expires_at <= Date.now()) {
        this.db.prepare("delete from temporal_taint where session_id = ?").run(row.session_id);
      } else {
        this.db.prepare("update temporal_taint set remaining_turns = ? where session_id = ?").run(remaining, row.session_id);
      }
    }
  }

  hasTemporal(sessionId: string): boolean {
    return this.activeTemporalRows(sessionId).length > 0;
  }

  close(): void {
    this.db.close();
  }

  clearListenerSession(sessionId: string): void {
    if (this.sessionScope !== "listener") throw new Error("Cannot clear a listener session from a shared state store.");
    const key = this.sessionKey(sessionId);
    this.db.exec("begin immediate");
    try {
      this.db.prepare("delete from session_state where scope_id = ?").run(key);
      this.db.prepare("delete from temporal_taint where session_id = ?").run(key);
      this.db.prepare("delete from user_statements where scope_id = ?").run(key);
      this.db.exec("commit");
    } catch (error) {
      this.db.exec("rollback");
      throw error;
    }
  }

  /** Record counts for operator status: all stored records, split into expiring and persistent memory provenance. */
  recordCounts(): { normal: number; persistent: number } {
    const rows = this.db.prepare("select persistent, count(*) as count from taint_records group by persistent").all() as Array<{ persistent: number; count: number }>;
    return {
      normal: rows.find((row) => row.persistent === 0)?.count ?? 0,
      persistent: rows.find((row) => row.persistent === 1)?.count ?? 0
    };
  }

  /** Stored session states across all scopes in this database, at most `limit` rows (unordered). */
  listSessions(limit = 1000): Array<{ key: string; state: SessionState }> {
    const rows = this.db.prepare("select scope_id, state_json from session_state limit ?").all(Math.max(1, Math.min(limit, 10_000))) as Array<{ scope_id: string; state_json: string }>;
    return rows.map((row) => ({ key: row.scope_id, state: { ...emptySession(), ...JSON.parse(row.state_json) as SessionState } }));
  }

  pruneExpired(now = new Date(), includePersistent = false): number {
    const before = this.db.prepare("select count(*) as count from taint_records").get() as { count: number };
    this.db.prepare("delete from taint_records where persistent = 0 and expires_at is not null and expires_at <= ?").run(now.toISOString());
    if (includePersistent) this.db.prepare("delete from taint_records where persistent = 1 and profile_id = ?").run(this.profileId);
    this.db.prepare("delete from temporal_taint where expires_at <= ? or remaining_turns <= 0").run(Date.now());
    const after = this.db.prepare("select count(*) as count from taint_records").get() as { count: number };
    return before.count - after.count;
  }

  private recordsForScope(sessionId: string, persistentOnly = false): TaintRecord[] {
    const scopeId = this.scopeId(sessionId);
    if (persistentOnly) return (this.db.prepare("select * from taint_records where persistent = 1 and profile_id = ? order by created_at asc").all(this.profileId) as TaintRow[]).map(rowToRecord);
    return (this.db.prepare("select * from taint_records where scope_id = ? or (persistent = 1 and profile_id = ?) order by created_at asc").all(scopeId, this.profileId) as TaintRow[]).map(rowToRecord);
  }

  private activeTemporalRows(sessionId: string): TemporalRow[] {
    const keys = this.temporalKeys(sessionId);
    const rows: TemporalRow[] = [];
    for (const key of keys) {
      const row = this.db.prepare("select * from temporal_taint where session_id = ?").get(key) as TemporalRow | undefined;
      if (!row) {
        continue;
      }
      if (row.expires_at <= Date.now() || row.remaining_turns <= 0) {
        this.db.prepare("delete from temporal_taint where session_id = ?").run(key);
        continue;
      }
      rows.push(row);
    }
    return rows;
  }

  private temporalKeys(sessionId: string): string[] {
    return [this.activityKey(sessionId)];
  }

  private activityKey(sessionId: string): string {
    return this.sessionScope === "listener" ? this.sessionKey(sessionId) : this.scopeId(sessionId);
  }

  private statementKey(sessionId: string): string {
    return this.sessionScope ? this.sessionKey(sessionId) : this.activityKey(sessionId);
  }

  private scopeId(sessionId: string): string {
    if (this.scope === "process") {
      return `process:${sessionId}`;
    }
    if (this.scope === "external_run_id") {
      return `run:${this.runId ?? sessionId}`;
    }
    return `profile:${this.profileId}`;
  }

  private ensureColumn(table: string, column: string, type: string): void {
    try {
      this.db.prepare(`alter table ${table} add column ${column} ${type}`).run();
    } catch {
      // Column already exists on fresh schemas.
    }
  }
}

function rowToRecord(row: TaintRow): TaintRecord {
  return {
    id: row.id,
    profileId: row.profile_id,
    scopeId: row.scope_id,
    runId: row.run_id ?? undefined,
    sessionId: row.session_id,
    sourceServer: row.source_server,
    sourceTool: row.source_tool,
    trust: row.trust,
    createdAt: row.created_at,
    expiresAt: row.expires_at ?? undefined,
    payloadHash: row.payload_hash,
    persistent: row.persistent === 1,
    provenanceIds: row.provenance_json ? JSON.parse(row.provenance_json) as string[] : [],
    detectorScore: row.detector_score,
    labels: JSON.parse(row.labels_json) as string[],
    classes: row.classes_json ? JSON.parse(row.classes_json) as TaintClass[] : ["untrusted"],
    fingerprint: JSON.parse(row.fingerprint_json) as TaintFingerprint
  };
}

function normalizeClasses(classes: TaintClass[] | undefined): TaintClass[] {
  const normalized: TaintClass[] = classes && classes.length > 0 ? classes : ["untrusted"];
  return [...new Set<TaintClass>(normalized)];
}

function matchesClassFilter(classes: TaintClass[], filter: TaintClass[] | undefined): boolean {
  return !filter || filter.some((taintClass) => classes.includes(taintClass));
}

// A tool result is fingerprinted to look up its provenance and again to store it; reuse the work.
type ProtectedFingerprint = TaintFingerprint & { fragmentLength: number };
const fingerprintCache = new Map<string, { key: KeyObject; normalized: string; base: ProtectedFingerprint }>();

function makeProtectedFingerprint(input: string, key: KeyObject, sensitive = false): ProtectedFingerprint {
  let cached = fingerprintCache.get(input);
  if (!cached || !cached.key.equals(key)) {
    const normalized = normalizeText(input);
    cached = {
      key,
      normalized,
      base: {
        normalized: hmacSha256Hex(key, normalized),
        fragmentLength: normalized.length,
        substrings: makeSubstrings(normalized).map((fragment) => hmacSha256Hex(key, fragment)),
        tokens: extractAtomicTokens(input).map(canonicalizeToken).filter(isMatchableToken).map((token) => hmacSha256Hex(key, token)),
        simhash: simhash(normalized),
        ...(isSubstringsTruncated(normalized) ? { truncated: true } : {})
      }
    };
    if (input.length >= 4096) {
      fingerprintCache.delete(input);
      fingerprintCache.set(input, cached);
      if (fingerprintCache.size > 8) fingerprintCache.delete(fingerprintCache.keys().next().value!);
    }
  }
  const base = { ...cached.base, substrings: [...cached.base.substrings], tokens: [...cached.base.tokens] };
  return sensitive ? { ...base, sensitiveFragments: makeSensitiveFragments(cached.normalized).map((fragment) => hmacSha256Hex(key, fragment)) } : base;
}

function canonicalizeToken(token: string): string {
  try {
    const url = new URL(token);
    url.hostname = canonicalHost(url.hostname);
    return url.toString();
  } catch {
    return normalizeText(token);
  }
}

function loadOrCreateHmacKey(path: string): KeyObject {
  mkdirSync(dirname(path), { recursive: true });
  if (!existsSync(path)) {
    try {
      writeFileSync(path, randomBytes(32).toString("hex"), { encoding: "utf8", mode: 0o600, flag: "wx" });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    }
  }
  let key = readFileSync(path, "utf8").trim();
  if (/^[\da-f]{0,63}$/iu.test(key)) {
    // A concurrent opener can see the key file between creation and its first write.
    const wait = new Int32Array(new SharedArrayBuffer(4));
    for (let attempt = 0; attempt < 10 && /^[\da-f]{0,63}$/iu.test(key); attempt++) {
      Atomics.wait(wait, 0, 0, 20);
      key = readFileSync(path, "utf8").trim();
    }
  }
  if (!/^[\da-f]{64}$/iu.test(key)) throw new Error(`Invalid Palizade taint key: ${path}`);
  // A key object is prepared once; a raw buffer is imported again on every hash, over ten times slower.
  return createSecretKey(Buffer.from(key, "hex"));
}

function dedupeMatches(matches: TaintMatch[]): TaintMatch[] {
  const seen = new Set<string>();
  const deduped: TaintMatch[] = [];
  for (const match of matches) {
    const key = `${match.taintId}:${match.reason}:${match.token ?? ""}`;
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push(match);
    }
  }
  return deduped;
}

function requireNodeSqlite(): { DatabaseSync: new (path: string) => SqliteDatabase } {
  const load = createRequire(resolve(process.cwd(), ".palizade", "taint-sqlite.cjs"));
  return load("node:sqlite") as { DatabaseSync: new (path: string) => SqliteDatabase };
}
