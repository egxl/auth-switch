export interface Env {
  BACKUPS: KVNamespace;
  UPLOAD_PIN: string;
}

interface AccountMeta {
  id: string;
  provider?: string;
  alias?: string;
  email?: string;
  updated_at: number;
  size: number;
}

const LEGACY_KEY = "backup:aswb";
const ACCT_PREFIX = "acct:";
const MAX_ATTEMPTS = 5;
const LOCKOUT_SECS = 900; // 15 minutes
const MAX_BYTES = 10 * 1024 * 1024; // 10 MiB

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
      if (!encoded || encoded.includes("/")) {
        return new Response("Invalid account path", { status: 400 });
      }
      const id = decodeURIComponent(encoded);
      const kvKey = `${ACCT_PREFIX}${encoded}`;

      if (request.method === "PUT") {
        const body = await request.arrayBuffer();
        if (body.byteLength === 0 || body.byteLength > MAX_BYTES) {
          return new Response("Invalid payload size", { status: 400 });
        }
        const meta: AccountMeta = {
          id,
          provider: request.headers.get("x-account-provider") ?? undefined,
          alias: request.headers.get("x-account-alias") ?? undefined,
          email: request.headers.get("x-account-email") ?? undefined,
          updated_at: Math.floor(Date.now() / 1000),
          size: body.byteLength,
        };
        await env.BACKUPS.put(kvKey, body, { metadata: meta });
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
