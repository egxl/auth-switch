import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const BUCKET = "asw-backups";
const LEGACY_PATH = "logins.aswb";
const INDEX_PATH = "accounts/index.json";
const MAX_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000;
const MAX_BYTES = 10 * 1024 * 1024;

interface AccountMeta {
  id: string;
  provider?: string;
  alias?: string;
  email?: string;
  updated_at: number;
  size: number;
}

const failedAttempts = new Map<string, { count: number; resetAt: number }>();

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

async function loadIndex(supabase: ReturnType<typeof createClient>): Promise<Record<string, AccountMeta>> {
  const { data } = await supabase.storage.from(BUCKET).download(INDEX_PATH);
  if (!data) return {};
  try {
    return JSON.parse(await data.text()) as Record<string, AccountMeta>;
  } catch {
    return {};
  }
}

async function saveIndex(
  supabase: ReturnType<typeof createClient>,
  index: Record<string, AccountMeta>,
) {
  await supabase.storage.from(BUCKET).upload(
    INDEX_PATH,
    new TextEncoder().encode(JSON.stringify(index)),
    { contentType: "application/json", upsert: true },
  );
}

Deno.serve(async (req: Request) => {
  if (!["PUT", "GET", "DELETE"].includes(req.method)) {
    return new Response("Method Not Allowed", { status: 405 });
  }

  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "unknown";
  const now = Date.now();
  const entry = failedAttempts.get(ip);
  if (entry && entry.resetAt > now && entry.count >= MAX_ATTEMPTS) {
    return new Response("Too many invalid PIN attempts", { status: 429 });
  }

  const expectedPin = Deno.env.get("UPLOAD_PIN") ?? "";
  const providedPin = req.headers.get("x-backup-pin");
  if (!(await pinsMatch(providedPin, expectedPin))) {
    const nextCount = entry && entry.resetAt > now ? entry.count + 1 : 1;
    failedAttempts.set(ip, { count: nextCount, resetAt: now + LOCKOUT_MS });
    return new Response("Unauthorized", { status: 401 });
  }
  failedAttempts.delete(ip);

  const supabase = createClient(
    Deno.env.get("SUPABASE_URL")!,
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
  );

  const pathname = new URL(req.url).pathname;
  const accountsPos = pathname.indexOf("/accounts");
  const subPath = accountsPos >= 0 ? pathname.slice(accountsPos) : "/";

  if (subPath === "/accounts" && req.method === "GET") {
    const index = await loadIndex(supabase);
    return Response.json({ accounts: Object.values(index) });
  }

  if (subPath.startsWith("/accounts/")) {
    const encoded = subPath.slice("/accounts/".length);
    if (!encoded || encoded.includes("/")) {
      return new Response("Invalid account path", { status: 400 });
    }
    const id = decodeURIComponent(encoded);
    const objectPath = `accounts/${encoded}.aswb`;

    if (req.method === "PUT") {
      const bytes = new Uint8Array(await req.arrayBuffer());
      if (bytes.byteLength === 0 || bytes.byteLength > MAX_BYTES) {
        return new Response("Invalid payload size", { status: 400 });
      }
      const { error } = await supabase.storage.from(BUCKET).upload(objectPath, bytes, {
        contentType: "application/octet-stream",
        upsert: true,
      });
      if (error) return new Response(error.message, { status: 500 });

      const index = await loadIndex(supabase);
      index[id] = {
        id,
        provider: req.headers.get("x-account-provider") ?? undefined,
        alias: req.headers.get("x-account-alias") ?? undefined,
        email: req.headers.get("x-account-email") ?? undefined,
        updated_at: Math.floor(Date.now() / 1000),
        size: bytes.byteLength,
      };
      await saveIndex(supabase, index);
      return new Response("OK", { status: 200 });
    }

    if (req.method === "GET") {
      const { data, error } = await supabase.storage.from(BUCKET).download(objectPath);
      if (error || !data) {
        return new Response("Account backup not found", { status: 404 });
      }
      return new Response(await data.arrayBuffer(), {
        status: 200,
        headers: { "content-type": "application/octet-stream" },
      });
    }

    if (req.method === "DELETE") {
      await supabase.storage.from(BUCKET).remove([objectPath]);
      const index = await loadIndex(supabase);
      delete index[id];
      await saveIndex(supabase, index);
      return new Response("Deleted", { status: 200 });
    }
  }

  if (req.method === "PUT") {
    const bytes = new Uint8Array(await req.arrayBuffer());
    if (bytes.byteLength === 0 || bytes.byteLength > MAX_BYTES) {
      return new Response("Invalid payload size", { status: 400 });
    }
    const { error } = await supabase.storage.from(BUCKET).upload(LEGACY_PATH, bytes, {
      contentType: "application/octet-stream",
      upsert: true,
    });
    if (error) return new Response(error.message, { status: 500 });
    return new Response("OK", { status: 200 });
  }

  if (req.method === "GET") {
    const { data, error } = await supabase.storage.from(BUCKET).download(LEGACY_PATH);
    if (error || !data) {
      return new Response("No backup found", { status: 404 });
    }
    return new Response(await data.arrayBuffer(), {
      status: 200,
      headers: { "content-type": "application/octet-stream" },
    });
  }

  return new Response("Method Not Allowed", { status: 405 });
});
