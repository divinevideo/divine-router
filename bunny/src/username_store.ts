// ABOUTME: Username store abstraction for Bunny Edge Scripting (NIP-05, WebFinger, ATProto DID, profiles).
// ABOUTME: Supports fixtures, Bunny Database and direct lookups from the name server.

import { NAME_SERVER_BACKEND_HOST, type UsernameData } from "./router.ts";

export interface UsernameStore {
  readonly resolvesAliases?: boolean;
  lookup(username: string): Promise<UsernameData | null>;
}

/**
 * Applies the same defensive dotless fallback as src/main.rs for stores that
 * do exact lookups. A store that resolves aliases supplies the final answer.
 */
export async function lookupUsernameWithFallback(
  store: UsernameStore,
  username: string,
): Promise<UsernameData | null> {
  const exact = await store.lookup(username);
  if (exact || store.resolvesAliases) {
    return exact;
  }

  if (username.includes(".")) {
    const dotless = username.replaceAll(".", "");
    if (dotless.length > 0) {
      return await store.lookup(dotless);
    }
  }

  return null;
}

export class NullUsernameStore implements UsernameStore {
  lookup(_username: string): Promise<UsernameData | null> {
    return Promise.resolve(null);
  }
}

/**
 * In-memory store compatible with Fastly's kv_usernames.json fixture format
 * (`{ "alice": { "data": "{...}" } }`) or direct `{ "user:alice": UsernameData }`.
 */
export class MemoryUsernameStore implements UsernameStore {
  private readonly records: Map<string, UsernameData>;

  constructor(entries: Record<string, UsernameData | { data: string }>) {
    this.records = new Map();
    for (const [rawKey, value] of Object.entries(entries)) {
      const normalizedKey = rawKey.startsWith("user:")
        ? rawKey.slice("user:".length).toLowerCase()
        : rawKey.toLowerCase();
      if ("data" in value && typeof value.data === "string") {
        try {
          this.records.set(normalizedKey, JSON.parse(value.data) as UsernameData);
        } catch {
          // Ignore malformed fixture entry
        }
      } else {
        this.records.set(normalizedKey, value as UsernameData);
      }
    }
  }

  lookup(username: string): Promise<UsernameData | null> {
    return Promise.resolve(this.records.get(username.toLowerCase()) ?? null);
  }
}

/**
 * Reads username records from a Bunny Database (libSQL Hrana HTTP pipeline API)
 * with a short in-isolate TTL cache to avoid repeated round trips on hot handles.
 *
 * Expected table schema:
 *   CREATE TABLE IF NOT EXISTS usernames (
 *     username TEXT PRIMARY KEY,
 *     pubkey TEXT NOT NULL,
 *     relays_json TEXT NOT NULL DEFAULT '[]',
 *     status TEXT NOT NULL DEFAULT 'active',
 *     atproto_did TEXT,
 *     atproto_state TEXT
 *   );
 */
export class BunnyDatabaseUsernameStore implements UsernameStore {
  private readonly cache = new Map<string, { value: UsernameData | null; expiresAt: number }>();

  constructor(
    private readonly dbUrl: string,
    private readonly authToken: string,
    private readonly ttlMs = 30_000,
    private readonly fetcher: typeof fetch = fetch,
    private readonly maxCacheEntries = 10_000,
    private readonly timeoutMs = 5_000,
  ) {}

  private setCache(key: string, value: UsernameData | null, expiresAt: number): void {
    if (this.cache.size >= this.maxCacheEntries && !this.cache.has(key)) {
      const oldestKey = this.cache.keys().next().value;
      if (oldestKey !== undefined) {
        this.cache.delete(oldestKey);
      }
    }
    this.cache.set(key, { value, expiresAt });
  }

  async lookup(username: string): Promise<UsernameData | null> {
    const key = username.toLowerCase();
    const now = Date.now();
    const cached = this.cache.get(key);
    if (cached && cached.expiresAt > now) {
      return cached.value;
    }

    const endpoint = `${this.dbUrl.replace(/\/$/, "")}/v2/pipeline`;
    try {
      const resp = await this.fetcher(endpoint, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${this.authToken}`,
        },
        signal: AbortSignal.timeout(this.timeoutMs),
        body: JSON.stringify({
          requests: [
            {
              type: "execute",
              stmt: {
                sql: "SELECT pubkey, relays_json, status, atproto_did, atproto_state FROM usernames WHERE username = ? LIMIT 1",
                args: [{ type: "text", value: key }],
              },
            },
            { type: "close" },
          ],
        }),
      });

      if (!resp.ok) {
        return null;
      }

      const payload = await resp.json() as {
        results?: Array<{
          type?: string;
          response?: {
            result?: {
              rows?: Array<Array<{ value?: string | null }>>;
            };
          };
        }>;
      };

      const firstResult = payload.results?.[0];
      const rows = firstResult?.response?.result?.rows;
      // libSQL Hrana returns HTTP 200 for per-statement SQL errors ({ type: "error" }).
      // Never cache transient statement/schema errors as negative lookups.
      if (!firstResult || (firstResult.type && firstResult.type !== "ok") || !Array.isArray(rows)) {
        return null;
      }

      const row = rows[0];
      if (!row || !row[0]?.value) {
        this.setCache(key, null, now + this.ttlMs);
        return null;
      }

      let relays: string[] = [];
      if (row[1]?.value) {
        try {
          const parsed = JSON.parse(row[1].value);
          if (Array.isArray(parsed)) {
            relays = parsed.filter((r): r is string => typeof r === "string");
          }
        } catch {
          relays = [];
        }
      }

      const record: UsernameData = {
        pubkey: row[0].value,
        relays,
        status: row[2]?.value ?? "",
        atproto_did: row[3]?.value ?? null,
        atproto_state: row[4]?.value ?? null,
      };
      this.setCache(key, record, now + this.ttlMs);
      return record;
    } catch {
      return null;
    }
  }
}

export class UsernameLookupUnavailable extends Error {}

/** The name server checks the exact name (including inactive records) before
 * considering a dotless alias. Never retry its negative answer under another name. */
export class NameServerUsernameStore implements UsernameStore {
  readonly resolvesAliases = true;

  constructor(private readonly fetcher: typeof fetch = fetch) {}

  async lookup(username: string): Promise<UsernameData | null> {
    // Reject padded names before the upstream can trim them.
    if (!username || username.length > 253 || /\s/u.test(username) ||
      username === "." || username === "..") return null;
    try {
      const response = await this.fetcher(
        `https://${NAME_SERVER_BACKEND_HOST}/api/username/lookup/${encodeURIComponent(username)}`,
        {
          headers: { accept: "application/json" },
          redirect: "error",
          signal: AbortSignal.timeout(2000),
        },
      );
      // A plain 404 also occurs when the deployment lacks this endpoint.
      if (![200, 404].includes(response.status) ||
        response.headers.get("content-type")?.split(";")[0].trim().toLowerCase() !== "application/json") {
        void response.body?.cancel().catch(() => {});
        throw new UsernameLookupUnavailable(`unexpected response (HTTP ${response.status})`);
      }
      const record = await response.json();
      if (response.status === 404 && record?.ok === false) {
        return null;
      }
      if (response.status !== 200 || record?.status !== "active" ||
        typeof record.pubkey !== "string" || !/^[0-9a-f]{64}$/.test(record.pubkey) ||
        !Array.isArray(record.relays) || !record.relays.every((r: unknown) => typeof r === "string")) {
        throw new UsernameLookupUnavailable(`invalid lookup payload (HTTP ${response.status})`);
      }
      const ready = record.atproto_state === "ready" &&
        typeof record.atproto_did === "string" && record.atproto_did.startsWith("did:");
      return {
        username_canonical: typeof record.username_canonical === "string" ? record.username_canonical : undefined,
        pubkey: record.pubkey,
        status: "active",
        relays: record.relays,
        atproto_state: ready ? "ready" : null,
        atproto_did: ready ? record.atproto_did : null,
      };
    } catch (error) {
      if (error instanceof UsernameLookupUnavailable) throw error;
      if (error instanceof DOMException && error.name === "TimeoutError") {
        throw new UsernameLookupUnavailable("request timed out");
      }
      if (error instanceof SyntaxError) throw new UsernameLookupUnavailable("malformed JSON");
      throw new UsernameLookupUnavailable("request failed");
    }
  }
}

export function createUsernameStoreFromEnv(env: Pick<typeof Deno.env, "get"> = Deno.env): UsernameStore {
  const setting = env.get("USERNAME_SOURCE");
  const source = setting?.trim().toLowerCase();
  if (source === "name-server") {
    return new NameServerUsernameStore();
  }
  if (setting && source !== "database") {
    throw new Error("USERNAME_SOURCE must be name-server, database or unset");
  }
  const dbUrl = env.get("BUNNY_DB_URL");
  const dbToken = env.get("BUNNY_DB_TOKEN");
  if (dbUrl && dbToken) {
    const ttlMs = Number.parseInt(env.get("USERNAME_CACHE_TTL_MS") ?? "30000", 10);
    return new BunnyDatabaseUsernameStore(
      dbUrl,
      dbToken,
      Number.isFinite(ttlMs) && ttlMs >= 0 ? ttlMs : 30_000,
    );
  }
  if (source === "database") {
    throw new Error("USERNAME_SOURCE=database requires BUNNY_DB_URL and BUNNY_DB_TOKEN");
  }
  return new NullUsernameStore();
}
