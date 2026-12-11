# Cloudflare Worker + KV Backup Endpoint

Zero-login, PIN-protected endpoint for `asw backup` and `asw restore`. The existing Workers KV namespace stores current account bundles and immutable content-addressed history. R2 can be configured as an optional history store when enabled for the account.

## Setup

1. Create a KV namespace and put its ID in `wrangler.toml`:
   ```bash
   npx wrangler kv namespace create BACKUPS
   ```

   The existing KV namespace is sufficient. If R2 is enabled for the account, create the optional history bucket and uncomment its binding in `wrangler.toml`:
   ```bash
   npx wrangler r2 bucket create asw-backup-history
   ```

2. Set your upload PIN as an encrypted Worker secret and deploy:
   ```bash
   npx wrangler secret put UPLOAD_PIN
   npx wrangler deploy
   ```

3. On your primary device (captures active logins + configures auto-upload + uploads immediately):
   ```bash
   asw backup init --url https://auth-switch-backup.<your-subdomain>.workers.dev
   ```

4. On a new device (restores logins + configures auto-upload in one command):
   ```bash
   asw restore --url https://auth-switch-backup.<your-subdomain>.workers.dev
   ```

## Account history API

`PUT /accounts/{encoded-id}` accepts optional `x-backup-version`; if omitted, the server assigns a UUID. Reusing an ID with identical bytes is idempotent; reusing it with different bytes returns `409`. The existing account `GET` and `DELETE` routes continue to address latest. Before replacing a pre-history latest bundle, the endpoint archives it as a baseline. Versions older than 30 days are removed during uploads, while the latest uploaded version is retained.

Without R2, each version is stored under a content hash in KV, so a conflicting write cannot overwrite the original object. KV is eventually consistent: concurrent writes with the same version ID but different bytes may briefly both be accepted, and history reads return `409` if both variants are visible. A read immediately after a write can also briefly miss that write. Retrying an already visible version never updates latest. Supply a stable `x-backup-version` on every upload to prevent a queued old upload from being treated as a new version. For concurrent writers, KV cannot provide atomic compare-and-set for latest; the most recently applied latest write can win even if it represents an older snapshot.

- `GET /accounts/{encoded-id}/versions` returns `{ "versions": [{ "id", "created_at", "size" }] }`.
- `GET /accounts/{encoded-id}/versions/{version_id}` returns the original bytes.
- `DELETE /accounts/{encoded-id}/versions` purges history while preserving latest.
- `DELETE /accounts/{encoded-id}` deletes latest and account metadata while preserving history.

Run synthetic route tests on Node 20 with `./deploy/cloudflare-worker/test/run.ps1`. The script uses `npx esbuild` and does not contact Cloudflare.
