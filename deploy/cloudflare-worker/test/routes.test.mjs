import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const worker = createRequire(import.meta.url)(process.env.ASW_WORKER_MODULE).default;
const PIN = "test-pin";

class MemoryKV {
  values = new Map();
  failNextPutFor = null;
  async get(key, type) {
    const value = this.values.get(key)?.value;
    if (value === undefined) return null;
    if (type === "json") return JSON.parse(typeof value === "string" ? value : new TextDecoder().decode(value));
    if (type === "arrayBuffer") return value instanceof ArrayBuffer ? value.slice(0) : value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength);
    return value;
  }
  async put(key, value, options = {}) {
    if (this.failNextPutFor === key) {
      this.failNextPutFor = null;
      throw new Error("synthetic KV write failure");
    }
    let stored = value;
    if (value instanceof ArrayBuffer) stored = value.slice(0);
    else if (ArrayBuffer.isView(value)) stored = value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength);
    this.values.set(key, { value: stored, metadata: options.metadata });
  }
  async delete(key) { this.values.delete(key); }
  async list({ prefix }) {
    const keys = [...this.values.entries()].filter(([name]) => name.startsWith(prefix)).map(([name, row]) => ({ name, metadata: row.metadata }));
    return { keys, list_complete: true };
  }
}

class MemoryR2 {
  objects = new Map();
  async head(key) { const value = this.objects.get(key); return value ? { size: value.byteLength } : null; }
  async get(key) {
    const value = this.objects.get(key);
    if (!value) return null;
    return { body: new Response(value.slice(0)).body, arrayBuffer: async () => value.slice(0) };
  }
  async put(key, value) { this.objects.set(key, value instanceof ArrayBuffer ? value.slice(0) : value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength)); }
  async delete(key) { this.objects.delete(key); }
  async list({ prefix }) {
    return { objects: [...this.objects.entries()].filter(([key]) => key.startsWith(prefix)).map(([key, value]) => ({ key, size: value.byteLength, uploaded: new Date(), customMetadata: undefined })), truncated: false };
  }
}

function fixture(withR2 = true) {
  const env = { BACKUPS: new MemoryKV(), UPLOAD_PIN: PIN, ...(withR2 ? { HISTORY: new MemoryR2() } : {}) };
  return { env, call: (method, path, body, headers = {}) => worker.fetch(new Request(`https://worker.test${path}`, {
    method,
    headers: { "x-backup-pin": PIN, ...headers },
    body: body === undefined ? undefined : body,
  }), env) };
}

async function put(call, version, bytes) {
  return call("PUT", "/accounts/acct", bytes, { "x-backup-version": version });
}
async function latest(call) { return new Uint8Array(await (await call("GET", "/accounts/acct")).arrayBuffer()); }
async function versions(call) { return (await (await call("GET", "/accounts/acct/versions")).json()).versions; }

test("PIN protects history routes", async () => {
  const { env } = fixture();
  const response = await worker.fetch(new Request("https://worker.test/accounts/acct/versions", { headers: { "x-backup-pin": "wrong" } }), env);
  assert.equal(response.status, 401);
});

test("archives preexisting latest as baseline and downloads exact version bytes", async () => {
  const { env, call } = fixture();
  await env.BACKUPS.put("acct:acct", new TextEncoder().encode("legacy").buffer);
  assert.equal((await put(call, "v1", "new-bytes")).status, 200);
  const entries = await versions(call);
  const baseline = entries.find(v => v.id.startsWith("baseline-"));
  assert.ok(baseline);
  assert.deepEqual(new Uint8Array(await (await call("GET", `/accounts/acct/versions/${baseline.id}`)).arrayBuffer()), new TextEncoder().encode("legacy"));
  assert.deepEqual(new Uint8Array(await (await call("GET", "/accounts/acct/versions/v1")).arrayBuffer()), new TextEncoder().encode("new-bytes"));
});

test("duplicate version uploads are idempotent and stale retries cannot roll latest back", async () => {
  const { call } = fixture();
  assert.equal((await put(call, "v1", "one")).status, 200);
  assert.equal((await put(call, "v2", "two")).status, 200);
  assert.equal((await put(call, "v1", "one")).status, 200);
  assert.deepEqual(await latest(call), new TextEncoder().encode("two"));
  assert.equal((await versions(call)).length, 2);
  assert.equal((await put(call, "v1", "changed")).status, 409);
  assert.deepEqual(await latest(call), new TextEncoder().encode("two"));
});

test("retention removes versions older than 30 days, and history purge preserves latest", async () => {
  const { call } = fixture();
  const now = Date.now;
  try {
    Date.now = () => 1_800_000_000_000 - 31 * 24 * 60 * 60 * 1000;
    assert.equal((await put(call, "old", "old")).status, 200);
    Date.now = () => 1_800_000_000_000;
    assert.equal((await put(call, "new", "new")).status, 200);
  } finally { Date.now = now; }
  assert.deepEqual((await versions(call)).map(v => v.id), ["new"]);
  assert.equal((await call("DELETE", "/accounts/acct")).status, 200);
  assert.equal((await versions(call)).length, 1);
  assert.equal((await put(call, "new", "new")).status, 200);
  assert.equal((await call("GET", "/accounts/acct")).status, 404, "a history retry must not restore deleted latest");
  assert.equal((await call("DELETE", "/accounts/acct/versions")).status, 200);
  assert.equal((await versions(call)).length, 0);
});

test("KV-only history fallback stores immutable versions and blocks stale retries", async () => {
  const { call, env } = fixture(false);
  await env.BACKUPS.put("acct:acct", new TextEncoder().encode("legacy").buffer);
  assert.equal((await put(call, "kv1", "first")).status, 200);
  assert.equal((await put(call, "kv2", "second")).status, 200);
  assert.equal((await put(call, "kv1", "first")).status, 200);
  assert.deepEqual(await latest(call), new TextEncoder().encode("second"));
  assert.deepEqual(new Uint8Array(await (await call("GET", "/accounts/acct/versions/kv1")).arrayBuffer()), new TextEncoder().encode("first"));
  assert.equal((await put(call, "kv1", "tampered")).status, 409);
  const listed = await versions(call);
  assert.ok(listed.some(v => v.id.startsWith("baseline-")));
  assert.ok(listed.some(v => v.id === "kv1"));
  assert.ok(listed.some(v => v.id === "kv2"));
  assert.equal((await call("DELETE", "/accounts/acct/versions")).status, 200);
  assert.deepEqual(await versions(call), []);
});

test("KV content addressing preserves concurrent conflicting variants instead of overwriting", async () => {
  const { call, env } = fixture(false);
  assert.equal((await put(call, "race", "original")).status, 200);
  const key = "version-data:acct:race:synthetic-second-hash";
  await env.BACKUPS.put(key, new TextEncoder().encode("other").buffer, {
    metadata: { id: "race", created_at: Math.floor(Date.now() / 1000), size: 5, hash: "synthetic-second-hash" },
  });
  assert.equal((await call("GET", "/accounts/acct/versions/race")).status, 409);
  assert.equal((await call("GET", "/accounts/acct/versions")).status, 409);
  const variants = [...env.BACKUPS.values.keys()].filter(name => name.startsWith("version-data:acct:race:"));
  assert.equal(variants.length, 2);
  const payloads = variants.map(name => new TextDecoder().decode(env.BACKUPS.values.get(name).value));
  assert.deepEqual(new Set(payloads), new Set(["original", "other"]));
});

test("retry heals latest after immutable history committed but latest write failed", async () => {
  const { call, env } = fixture(false);
  env.BACKUPS.failNextPutFor = "acct:acct";
  assert.equal((await put(call, "recover", "recoverable")).status, 500);
  assert.equal((await call("GET", "/accounts/acct")).status, 404);
  assert.equal((await put(call, "recover", "recoverable")).status, 200);
  assert.deepEqual(await latest(call), new TextEncoder().encode("recoverable"));
});
