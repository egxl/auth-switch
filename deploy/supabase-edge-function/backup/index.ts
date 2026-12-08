import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const BUCKET = "asw-backups";
const OBJECT_PATH = "logins.aswb";
const MAX_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000;
const MAX_BYTES = 10 * 1024 * 1024;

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

Deno.serve(async (req: Request) => {
  if (req.method !== "PUT" && req.method !== "GET") {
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

  if (req.method === "PUT") {
    const bytes = new Uint8Array(await req.arrayBuffer());
    if (bytes.byteLength === 0 || bytes.byteLength > MAX_BYTES) {
      return new Response("Invalid payload size", { status: 400 });
    }
    const { error } = await supabase.storage.from(BUCKET).upload(OBJECT_PATH, bytes, {
      contentType: "application/octet-stream",
      upsert: true,
    });
    if (error) {
      return new Response(error.message, { status: 500 });
    }
    return new Response("OK", { status: 200 });
  }

  const { data, error } = await supabase.storage.from(BUCKET).download(OBJECT_PATH);
  if (error || !data) {
    return new Response("No backup found", { status: 404 });
  }
  return new Response(await data.arrayBuffer(), {
    status: 200,
    headers: { "content-type": "application/octet-stream" },
  });
});
