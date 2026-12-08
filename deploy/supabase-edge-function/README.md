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
