export interface Env {
  BACKUPS: KVNamespace;
  UPLOAD_PIN: string;
}

const OBJECT_KEY = "backup:aswb";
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
    if (request.method !== "PUT" && request.method !== "GET") {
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

    if (request.method === "PUT") {
      const body = await request.arrayBuffer();
      if (body.byteLength === 0 || body.byteLength > MAX_BYTES) {
        return new Response("Invalid payload size", { status: 400 });
      }
      await env.BACKUPS.put(OBJECT_KEY, body);
      return new Response("OK", { status: 200 });
    }

    const data = await env.BACKUPS.get(OBJECT_KEY, "arrayBuffer");
    if (!data) {
      return new Response("No backup found", { status: 404 });
    }
    return new Response(data, {
      status: 200,
      headers: { "content-type": "application/octet-stream" },
    });
  },
};
