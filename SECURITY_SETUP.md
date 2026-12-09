# Cookie authentication deployment notes

This update changes login from a username stored in browser localStorage to a server-verified session cookie. Existing users must log in again after deployment.

## Before deploying

1. Back up the `autoclassroom-db` D1 database.
2. Apply the migration exactly once:

   ```sh
   wrangler d1 migrations apply autoclassroom-db --remote
   ```

   This creates the `sessions` table and adds `autolinks_enabled` (default enabled) to `users`.
3. Set a high-entropy `PEPPER_SECRET` in the Cloudflare Pages project. Generate 32 or more random characters and store it as a secret, not a normal variable. With Wrangler:

   ```sh
   wrangler pages secret put PEPPER_SECRET --project-name autoclassroom
   ```

   If this deployment is managed through the Cloudflare dashboard, add `PEPPER_SECRET` under **Workers & Pages → your Pages project → Settings → Variables and Secrets**, mark it as a secret, then redeploy.
4. Deploy the site so the new API and HTML are live together.

The D1 binding must remain named `DB` and point to `autoclassroom-db`. The API refuses to hash passwords if the pepper is missing or shorter than 32 characters. Keep the same pepper permanently; changing it will make existing password hashes fail unless passwords are reset.

## After deploying

- Visit the site and log in again. The server will set a `Secure`, `HttpOnly`, `SameSite=Lax` cookie; browser JavaScript cannot read it.
- Check that login, refresh, settings save, Siri link generation, logout, and login again all work.
- The cookie requires HTTPS. Use the deployed HTTPS site, not a plain HTTP local address.
- Add a Cloudflare rate-limiting/WAF rule for repeated POST requests to `/api/auth`, especially `action=login` and `action=register`. This code validates input and origin but does not implement a distributed rate limiter.
- Sessions expire after 30 days. Expired sessions are cleaned up opportunistically when a user logs in.

## Important migration note

The migration is intentionally one-time. Do not apply it a second time because SQLite will report that `autolinks_enabled` already exists. If it has already been applied, do not rerun it; verify the `sessions` table and the `users.autolinks_enabled` column exist instead.
