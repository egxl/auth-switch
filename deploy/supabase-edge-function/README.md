# Supabase Edge Function + Storage Backup Endpoint

Zero-login, PIN-protected endpoint for `asw backup` and `asw restore`.

## Setup

1. In your Supabase dashboard, create a **private** Storage bucket named `asw-backups`.
2. Set the upload PIN secret and deploy the Edge Function with `--no-verify-jwt` (authentication is enforced by `UPLOAD_PIN`):
   ```bash
   supabase secrets set UPLOAD_PIN="<your-pin>"
   supabase functions deploy backup --no-verify-jwt --project-ref <PROJECT_REF>
   ```
   *(Supabase automatically injects `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` into Edge Functions.)*

3. Connect `asw` on your device:
   ```bash
   asw backup init --url https://<PROJECT_REF>.supabase.co/functions/v1/backup
   ```
   - Upload anytime: `asw backup` (or press `b` in the TUI)
   - Auto-uploads automatically on `asw add`, `asw remove`, `asw import`, `asw switch`, `asw auto`, and token refreshes.
   - Restore on a new device: `asw restore --url https://<PROJECT_REF>.supabase.co/functions/v1/backup`

## Account history API

`PUT /accounts/{encoded-id}` accepts optional `x-backup-version`; if omitted, the server assigns a UUID. Reusing an ID with identical bytes is idempotent; reusing it with different bytes returns `409`. The existing account `GET` and `DELETE` routes continue to address latest. Before replacing a pre-history latest bundle, the endpoint archives it as a baseline. Versions older than 30 days are removed during uploads, while the latest uploaded version is retained.

- `GET /accounts/{encoded-id}/versions` returns `{ "versions": [{ "id", "created_at", "size" }] }`.
- `GET /accounts/{encoded-id}/versions/{version_id}` returns the original bytes.
- `DELETE /accounts/{encoded-id}/versions` purges history while preserving latest.
- `DELETE /accounts/{encoded-id}` deletes latest and account metadata while preserving history.
