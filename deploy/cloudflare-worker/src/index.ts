export interface Env {
  BACKUPS: KVNamespace;
  HISTORY?: R2Bucket;
  UPLOAD_PIN: string;
}

interface AccountMeta {
  id: string;
  provider?: string;
  alias?: string;
  email?: string;
  updated_at: number;
  size: number;
  version_id?: string;
}

const LEGACY_KEY = "backup:aswb";
const ACCT_PREFIX = "acct:";
const MAX_ATTEMPTS = 5;
const LOCKOUT_SECS = 900; // 15 minutes
const MAX_BYTES = 10 * 1024 * 1024; // 10 MiB
const HISTORY_DATA_PREFIX = "version-data:";
const RETENTION_SECS = 30 * 24 * 60 * 60;

interface VersionMeta { id: string; created_at: number; size: number }

function versionKey(encoded: string, id: string) { return `accounts/${encoded}/versions/${id}`; }
function historyDataPrefix(encoded: string, id?: string) { return `${HISTORY_DATA_PREFIX}${encoded}:${id ? `${id}:` : ""}`; }

async function bytesHash(bytes: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
}

async function listKvHistory(env: Env, prefix: string) {
  const keys: Array<{ name: string; metadata?: VersionMeta & { hash?: string } }> = [];
  let cursor: string | undefined;
  do {
    const page = await env.BACKUPS.list<VersionMeta & { hash?: string }>({ prefix, cursor });
    keys.push(...page.keys);
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  return keys;
}

async function matchingVersions(env: Env, encoded: string, id?: string): Promise<VersionMeta[]> {
  if (!env.HISTORY) {
    const keys = await listKvHistory(env, historyDataPrefix(encoded, id));
    return keys.map(k => k.metadata).filter((m): m is VersionMeta => !!m);
  }
  const prefix = `${versionKey(encoded, id ?? "").replace(/\/$/, "")}`;
  const objects = await env.HISTORY.list({ prefix: id ? `${prefix}/` : `accounts/${encoded}/versions/` });
  const found = objects.objects.map(o => {
    const parts = o.key.split("/");
    const hasHash = parts.length >= 5;
    const versionId = hasHash ? parts[parts.length - 2] : parts[parts.length - 1];
    return { id: versionId, created_at: Number(o.customMetadata?.created_at) || (o.uploaded ? Math.floor(o.uploaded.getTime() / 1000) : 0), size: o.size, hash: o.customMetadata?.hash ?? (hasHash ? parts[parts.length - 1] : "legacy") };
  });
  if (id) {
    const legacy = await env.HISTORY.head(versionKey(encoded, id));
    if (legacy) found.push({ id, created_at: legacy.uploaded ? Math.floor(legacy.uploaded.getTime() / 1000) : 0, size: legacy.size, hash: "legacy" });
  }
  return found;
}

async function listVersionMeta(env: Env, encoded: string): Promise<VersionMeta[]> {
  const found = await matchingVersions(env, encoded);
  const grouped = new Map<string, VersionMeta & { hash?: string }>();
  for (const version of found) {
    const withHash = version as VersionMeta & { hash?: string };
    const prior = grouped.get(version.id);
    if (prior && prior.hash !== withHash.hash) throw new Error("Conflicting content found for version ID");
    grouped.set(version.id, withHash);
  }
  return [...grouped.values()].map(({ id, created_at, size }) => ({ id, created_at, size }));
}

async function getStoredVersion(env: Env, encoded: string, id: string): Promise<{ bytes: ArrayBuffer; meta: VersionMeta } | null> {
  const entries = await matchingVersions(env, encoded, id);
  const hashes = new Set(entries.map(v => (v as VersionMeta & { hash?: string }).hash ?? "legacy"));
  if (hashes.size > 1) throw new Error("Conflicting content found for version ID");
  if (!entries.length) {
    if (env.HISTORY) {
      const legacy = await env.HISTORY.get(versionKey(encoded, id));
      if (legacy) return { bytes: await legacy.arrayBuffer(), meta: { id, created_at: 0, size: legacy.size } };
    }
    return null;
  }
  if (!env.HISTORY) {
    const page = await listKvHistory(env, historyDataPrefix(encoded, id));
    if (!page.length) return null;
    const value = await env.BACKUPS.get(page[0].name, "arrayBuffer");
    return value ? { bytes: value, meta: entries[0] } : null;
  }
  const listed = await env.HISTORY.list({ prefix: `accounts/${encoded}/versions/${id}/` });
  const object = listed.objects[0]
    ? await env.HISTORY.get(listed.objects[0].key)
    : await env.HISTORY.get(versionKey(encoded, id));
  return object ? { bytes: await object.arrayBuffer(), meta: entries[0] } : null;
}

async function assertStoredVersion(env: Env, encoded: string, id: string, bytes: ArrayBuffer) {
  if (!env.HISTORY) {
    const hash = await bytesHash(bytes);
    const contentAddressed = await env.BACKUPS.get(`${historyDataPrefix(encoded, id)}${hash}`, "arrayBuffer");
    if (contentAddressed) return true;
  }
  const stored = await getStoredVersion(env, encoded, id);
  if (!stored) return false;
  const prior = stored.bytes;
  const expected = new Uint8Array(bytes);
  if (prior.byteLength !== expected.byteLength || new Uint8Array(prior).some((b, i) => b !== expected[i])) {
    throw new Error("Version ID already exists with different bytes");
  }
  return true;
}

async function keepVersion(env: Env, encoded: string, id: string, bytes: ArrayBuffer, createdAt: number) {
  const stored = await getStoredVersion(env, encoded, id);
  if (stored) await assertStoredVersion(env, encoded, id, bytes);
  else {
    const hash = await bytesHash(bytes);
    const meta = { id, created_at: createdAt, size: bytes.byteLength, hash };
    if (env.HISTORY) await env.HISTORY.put(`${versionKey(encoded, id)}/${hash}`, bytes, { customMetadata: { id, created_at: String(createdAt), size: String(bytes.byteLength), hash } });
    else await env.BACKUPS.put(`${historyDataPrefix(encoded, id)}${hash}`, bytes, { metadata: meta });
  }
  const versions = await matchingVersions(env, encoded);
  const cutoff = Math.floor(Date.now() / 1000) - RETENTION_SECS;
  const retained = versions.filter(v => v.created_at >= cutoff || v.id === id);
  for (const v of versions) if (!retained.some(r => r.id === v.id)) {
    if (env.HISTORY) {
      const objects = await env.HISTORY.list({ prefix: `accounts/${encoded}/versions/${v.id}/` });
      await Promise.all(objects.objects.map(o => env.HISTORY!.delete(o.key)));
      await env.HISTORY.delete(versionKey(encoded, v.id));
    } else {
      const objects = await listKvHistory(env, historyDataPrefix(encoded, v.id));
      await Promise.all(objects.map(o => env.BACKUPS.delete(o.name)));
    }
  }
}

async function sha256Bytes(value: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return new Uint8Array(digest);
}

async function pinsMatch(provided: string | null, expected: string): Promise<boolean> {
  if (!provided || !expected) return false;
  const [a, b] = await Promise.all([sha256Bytes(provided), sha256Bytes(expected)]);
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (!["PUT", "GET", "DELETE"].includes(request.method)) {
      return new Response("Method Not Allowed", { status: 405 });
    }

    const ip = request.headers.get("CF-Connecting-IP") ?? "unknown";
    const lockKey = `fail:${ip}`;
    const fails = Number((await env.BACKUPS.get(lockKey)) ?? "0");
    if (fails >= MAX_ATTEMPTS) {
      return new Response("Too many invalid PIN attempts", { status: 429 });
    }

    const providedPin = request.headers.get("x-backup-pin");
    if (!(await pinsMatch(providedPin, env.UPLOAD_PIN))) {
      await env.BACKUPS.put(lockKey, String(fails + 1), { expirationTtl: LOCKOUT_SECS });
      return new Response("Unauthorized", { status: 401 });
    }

    if (fails > 0) {
      await env.BACKUPS.delete(lockKey);
    }

    const pathname = new URL(request.url).pathname;

    // GET /accounts -> list per-account backups
    if (pathname === "/accounts" && request.method === "GET") {
      const accounts: AccountMeta[] = [];
      let cursor: string | undefined;
      do {
        const page = await env.BACKUPS.list<AccountMeta>({ prefix: ACCT_PREFIX, cursor });
        for (const key of page.keys) {
          if (key.metadata) {
            accounts.push(key.metadata);
          } else {
            accounts.push({
              id: decodeURIComponent(key.name.slice(ACCT_PREFIX.length)),
              updated_at: 0,
              size: 0,
            });
          }
        }
        cursor = page.list_complete ? undefined : page.cursor;
      } while (cursor);
      return Response.json({ accounts });
    }

    // /accounts/<encoded-id> -> per-account PUT/GET/DELETE
    if (pathname.startsWith("/accounts/")) {
      const encoded = pathname.slice("/accounts/".length);
      if (!encoded) return new Response("Invalid account path", { status: 400 });
      const id = decodeURIComponent(encoded);
      const kvKey = `${ACCT_PREFIX}${encoded}`;

      const versionMatch = encoded.match(/^(.+)\/versions\/([^/]+)$/);
      if (versionMatch) {
        if (request.method === "GET") {
          const account = versionMatch[1];
          const versionId = decodeURIComponent(versionMatch[2]);
          try {
            const stored = await getStoredVersion(env, account, versionId);
            if (!stored) return new Response("Version not found", { status: 404 });
            return new Response(stored.bytes, { headers: { "content-type": "application/octet-stream" } });
          } catch (error) { return new Response(String(error), { status: 409 }); }
        }
        return new Response("Method Not Allowed", { status: 405 });
      }

      if (encoded.endsWith("/versions")) {
        const account = encoded.slice(0, -"/versions".length);
        if (request.method === "DELETE") {
          if (env.HISTORY) {
            const objects = await env.HISTORY.list({ prefix: `accounts/${account}/versions/` });
            await Promise.all(objects.objects.map(o => env.HISTORY!.delete(o.key)));
          } else {
            const objects = await listKvHistory(env, historyDataPrefix(account));
            await Promise.all(objects.map(o => env.BACKUPS.delete(o.name)));
          }
          return new Response("History purged", { status: 200 });
        }
        if (request.method !== "GET") return new Response("Method Not Allowed", { status: 405 });
        try {
          const versions = await listVersionMeta(env, account);
          return Response.json({ versions: versions.sort((a, b) => b.created_at - a.created_at) });
        } catch (error) { return new Response(String(error), { status: 409 }); }
      }

      if (encoded.includes("/")) return new Response("Invalid account path", { status: 400 });

      if (request.method === "PUT") {
        const body = await request.arrayBuffer();
        if (body.byteLength === 0 || body.byteLength > MAX_BYTES) {
          return new Response("Invalid payload size", { status: 400 });
        }
        const versionId = request.headers.get("x-backup-version") ?? crypto.randomUUID();
        if (!/^[A-Za-z0-9_-]{1,100}$/.test(versionId)) return new Response("Invalid version ID", { status: 400 });
        const meta: AccountMeta = {
          id,
          provider: request.headers.get("x-account-provider") ?? undefined,
          alias: request.headers.get("x-account-alias") ?? undefined,
          email: request.headers.get("x-account-email") ?? undefined,
          updated_at: Math.floor(Date.now() / 1000),
          size: body.byteLength,
          version_id: versionId,
        };
        try {
          const prior = await env.BACKUPS.get(kvKey, "arrayBuffer");
          const history = await matchingVersions(env, encoded);
          const alreadyStored = history.some(version => version.id === versionId);
          if (alreadyStored) {
            if (!(await assertStoredVersion(env, encoded, versionId, body))) throw new Error("Stored version is missing");
            if (!prior && !(await env.BACKUPS.get(`deleted:${encoded}`))) {
              const stored = await getStoredVersion(env, encoded, versionId);
              if (stored) await env.BACKUPS.put(kvKey, stored.bytes, { metadata: meta });
            }
            return new Response("OK", { status: 200 });
          }
          if (await assertStoredVersion(env, encoded, versionId, body)) {
            if (!prior && !(await env.BACKUPS.get(`deleted:${encoded}`))) {
              const stored = await getStoredVersion(env, encoded, versionId);
              if (stored) await env.BACKUPS.put(kvKey, stored.bytes, { metadata: meta });
            }
            return new Response("OK", { status: 200 });
          }
          if (prior && history.length === 0) await keepVersion(env, encoded, `baseline-${meta.updated_at}`, prior, meta.updated_at - 1);
          await keepVersion(env, encoded, versionId, body, meta.updated_at);
        } catch (error) {
          return new Response(String(error), { status: 409 });
        }
        try {
          await env.BACKUPS.put(kvKey, body, { metadata: meta });
          await env.BACKUPS.delete(`deleted:${encoded}`);
        } catch (error) { return new Response(String(error), { status: 500 }); }
        return new Response("OK", { status: 200 });
      }

      if (request.method === "GET") {
        const data = await env.BACKUPS.get(kvKey, "arrayBuffer");
        if (!data) {
          return new Response("Account backup not found", { status: 404 });
        }
        return new Response(data, {
          status: 200,
          headers: { "content-type": "application/octet-stream" },
        });
      }

      if (request.method === "DELETE") {
        await env.BACKUPS.put(`deleted:${encoded}`, "1");
        await env.BACKUPS.delete(kvKey);
        return new Response("Deleted", { status: 200 });
      }
    }

    // Legacy single-bundle endpoints (PUT / or GET /)
    if (request.method === "PUT") {
      const body = await request.arrayBuffer();
      if (body.byteLength === 0 || body.byteLength > MAX_BYTES) {
        return new Response("Invalid payload size", { status: 400 });
      }
      await env.BACKUPS.put(LEGACY_KEY, body);
      return new Response("OK", { status: 200 });
    }

    if (request.method === "GET") {
      const data = await env.BACKUPS.get(LEGACY_KEY, "arrayBuffer");
      if (!data) {
        return new Response("No backup found", { status: 404 });
      }
      return new Response(data, {
        status: 200,
        headers: { "content-type": "application/octet-stream" },
      });
    }

    return new Response("Method Not Allowed", { status: 405 });
  },
};
