import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const BUCKET = "asw-backups";
const LEGACY_PATH = "logins.aswb";
const INDEX_PATH = "accounts/index.json";
const TOMBSTONE_PREFIX = "accounts/deleted/";
const MAX_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000;
const MAX_BYTES = 10 * 1024 * 1024;
const RETENTION_SECS = 30 * 24 * 60 * 60;

interface VersionMeta { id: string; created_at: number; size: number }

interface AccountMeta {
  id: string;
  provider?: string;
  alias?: string;
  email?: string;
  updated_at: number;
  size: number;
  version_id?: string;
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
  const { error } = await supabase.storage.from(BUCKET).upload(
    INDEX_PATH,
    new TextEncoder().encode(JSON.stringify(index)),
    { contentType: "application/json", upsert: true },
  );
  if (error) throw new Error(error.message);
}

function versionsIndexPath(encoded: string) { return `accounts/${encoded}/versions.json`; }
function versionObjectPath(encoded: string, id: string) { return `accounts/${encoded}/versions/${id}.aswb`; }
function tombstonePath(encoded: string) { return `${TOMBSTONE_PREFIX}${encoded}`; }

async function loadVersions(supabase: ReturnType<typeof createClient>, encoded: string): Promise<VersionMeta[]> {
  const { data } = await supabase.storage.from(BUCKET).download(versionsIndexPath(encoded));
  if (!data) return [];
  try { return JSON.parse(await data.text()) as VersionMeta[]; } catch { return []; }
}

async function saveVersions(supabase: ReturnType<typeof createClient>, encoded: string, versions: VersionMeta[]) {
  const { error } = await supabase.storage.from(BUCKET).upload(versionsIndexPath(encoded),
    new TextEncoder().encode(JSON.stringify(versions)), { contentType: "application/json", upsert: true });
  if (error) throw new Error(error.message);
}

async function assertStoredVersion(supabase: ReturnType<typeof createClient>, encoded: string, id: string, bytes: Uint8Array) {
  const { data, error } = await supabase.storage.from(BUCKET).download(versionObjectPath(encoded, id));
  if (error || !data) throw new Error("Stored version is missing");
  const old = new Uint8Array(await data.arrayBuffer());
  if (old.length !== bytes.length || old.some((b, i) => b !== bytes[i])) throw new Error("Version ID already exists with different bytes");
}

async function putVersion(supabase: ReturnType<typeof createClient>, encoded: string, id: string, bytes: Uint8Array, createdAt: number) {
  const path = versionObjectPath(encoded, id);
  const { data: existing } = await supabase.storage.from(BUCKET).download(path);
  if (existing) {
    await assertStoredVersion(supabase, encoded, id, bytes);
  } else {
    const { error } = await supabase.storage.from(BUCKET).upload(path, bytes, { contentType: "application/octet-stream", upsert: false });
    if (error) throw new Error(error.message);
  }
  const versions = await loadVersions(supabase, encoded);
  if (!versions.some(v => v.id === id)) versions.push({ id, created_at: createdAt, size: bytes.length });
  const cutoff = Math.floor(Date.now() / 1000) - RETENTION_SECS;
  const retained = versions.filter(v => v.created_at >= cutoff || v.id === id);
  const expired = versions.filter(v => !retained.some(r => r.id === v.id));
  if (expired.length) await supabase.storage.from(BUCKET).remove(expired.map(v => versionObjectPath(encoded, v.id)));
  await saveVersions(supabase, encoded, retained);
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
    if (!encoded) return new Response("Invalid account path", { status: 400 });
    const historyMatch = encoded.match(/^(.+)\/versions\/([^/]+)$/);
    if (historyMatch) {
      if (req.method !== "GET") return new Response("Method Not Allowed", { status: 405 });
      const { data, error } = await supabase.storage.from(BUCKET).download(versionObjectPath(historyMatch[1], decodeURIComponent(historyMatch[2])));
      if (error || !data) return new Response("Version not found", { status: 404 });
      return new Response(await data.arrayBuffer(), { headers: { "content-type": "application/octet-stream" } });
    }
    if (encoded.endsWith("/versions")) {
      const account = encoded.slice(0, -"/versions".length);
      if (req.method === "DELETE") {
        const versions = await loadVersions(supabase, account);
        if (versions.length) await supabase.storage.from(BUCKET).remove(versions.map(v => versionObjectPath(account, v.id)));
        await supabase.storage.from(BUCKET).remove([versionsIndexPath(account)]);
        return new Response("History purged", { status: 200 });
      }
      if (req.method !== "GET") return new Response("Method Not Allowed", { status: 405 });
      const versions = await loadVersions(supabase, account);
      return Response.json({ versions: versions.sort((a, b) => b.created_at - a.created_at) });
    }
    if (encoded.includes("/")) return new Response("Invalid account path", { status: 400 });
    const id = decodeURIComponent(encoded);
    const objectPath = `accounts/${encoded}.aswb`;

    if (req.method === "PUT") {
      const bytes = new Uint8Array(await req.arrayBuffer());
      if (bytes.byteLength === 0 || bytes.byteLength > MAX_BYTES) {
        return new Response("Invalid payload size", { status: 400 });
      }
      const versionId = req.headers.get("x-backup-version") ?? crypto.randomUUID();
      if (!/^[A-Za-z0-9_-]{1,100}$/.test(versionId)) return new Response("Invalid version ID", { status: 400 });
      const index = await loadIndex(supabase);
      const { data: previous } = await supabase.storage.from(BUCKET).download(objectPath);
      try {
        const history = await loadVersions(supabase, encoded);
        const { data: archivedVersion } = await supabase.storage.from(BUCKET).download(versionObjectPath(encoded, versionId));
        if (history.some(version => version.id === versionId) || archivedVersion) {
          await assertStoredVersion(supabase, encoded, versionId, bytes);
          if (!history.some(version => version.id === versionId)) {
            await putVersion(supabase, encoded, versionId, bytes, Math.floor(Date.now() / 1000));
          }
          const { data: tombstone } = await supabase.storage.from(BUCKET).download(tombstonePath(encoded));
          if (!previous && !tombstone) {
            const { data: archived } = await supabase.storage.from(BUCKET).download(versionObjectPath(encoded, versionId));
            if (archived) {
              const { error } = await supabase.storage.from(BUCKET).upload(objectPath, new Uint8Array(await archived.arrayBuffer()), {
                contentType: "application/octet-stream", upsert: true,
              });
              if (error) throw new Error(error.message);
              await supabase.storage.from(BUCKET).remove([tombstonePath(encoded)]);
              index[id] = { id, provider: req.headers.get("x-account-provider") ?? undefined,
                alias: req.headers.get("x-account-alias") ?? undefined, email: req.headers.get("x-account-email") ?? undefined,
                updated_at: Math.floor(Date.now() / 1000), size: bytes.byteLength, version_id: versionId };
              await saveIndex(supabase, index);
            }
          } else if (previous) {
            const latestBytes = new Uint8Array(await previous.arrayBuffer());
            if (latestBytes.length === bytes.length && latestBytes.every((b, i) => b === bytes[i]) && index[id]?.version_id !== versionId) {
              index[id] = { id, provider: req.headers.get("x-account-provider") ?? undefined,
                alias: req.headers.get("x-account-alias") ?? undefined, email: req.headers.get("x-account-email") ?? undefined,
                updated_at: Math.floor(Date.now() / 1000), size: bytes.byteLength, version_id: versionId };
              await saveIndex(supabase, index);
            }
          }
          return new Response("OK", { status: 200 });
        }
        if (previous && !history.length) {
          await putVersion(supabase, encoded, `baseline-${Math.floor(Date.now() / 1000)}`, new Uint8Array(await previous.arrayBuffer()), Math.floor(Date.now() / 1000) - 1);
        }
        await putVersion(supabase, encoded, versionId, bytes, Math.floor(Date.now() / 1000));
      } catch (error) { return new Response(String(error), { status: 409 }); }
      const { error } = await supabase.storage.from(BUCKET).upload(objectPath, bytes, {
        contentType: "application/octet-stream",
        upsert: true,
      });
      if (error) return new Response(error.message, { status: 500 });

      index[id] = {
        id,
        provider: req.headers.get("x-account-provider") ?? undefined,
        alias: req.headers.get("x-account-alias") ?? undefined,
        email: req.headers.get("x-account-email") ?? undefined,
        updated_at: Math.floor(Date.now() / 1000),
        size: bytes.byteLength,
        version_id: versionId,
      };
      await saveIndex(supabase, index);
      await supabase.storage.from(BUCKET).remove([tombstonePath(encoded)]);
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
      const { error: tombstoneError } = await supabase.storage.from(BUCKET).upload(tombstonePath(encoded), new TextEncoder().encode("deleted"), {
        contentType: "text/plain", upsert: true,
      });
      if (tombstoneError) return new Response(tombstoneError.message, { status: 500 });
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
