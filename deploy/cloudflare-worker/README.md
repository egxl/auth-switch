# Cloudflare Worker + KV Backup Endpoint

Zero-login, PIN-protected endpoint for `asw backup` and `asw restore` using Workers KV (free tier, no R2 billing setup needed).

## Setup

1. Create a KV namespace and put its ID in `wrangler.toml`:
   ```bash
   npx wrangler kv namespace create BACKUPS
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
