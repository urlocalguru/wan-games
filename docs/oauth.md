# OAuth login (Google)

LAN Games supports signing in with Google via OAuth2 (authorization-code
flow, no Passport). Local username/password login keeps working unchanged.

## Setup

1. Create an OAuth client in Google Cloud Console
   (APIs & Services → Credentials → Create Credentials → OAuth client ID,
   type "Web application").
2. Add the authorized redirect URI — it must match exactly, including the
   path:

   ```
   ${PUBLIC_URL}/api/auth/google/callback
   ```

   For example, if the app is served at `https://games.example.com`, the
   redirect URI is `https://games.example.com/api/auth/google/callback`.
3. Set the environment variables (see `.env.example`):

   ```
   GOOGLE_CLIENT_ID=<your client id>
   GOOGLE_CLIENT_SECRET=<your client secret>
   PUBLIC_URL=https://games.example.com
   ```

   `PUBLIC_URL` is the public origin users reach the app at. It is required
   when the app sits behind a reverse proxy (SWAG / Cloudflare Tunnel),
   because the app itself only sees plain `http://` internally — without
   `PUBLIC_URL` the redirect URI sent to Google would be wrong and Google
   would reject it.

   Without `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` the Google button is
   hidden and `/api/auth/google` returns 404. No other provider is wired up
   yet; Twitch and Discord are added later as provider config entries.

## Where the credentials live

Credentials are read from the encrypted store first and from the environment
variables second, so a value saved in the database wins over the one in
`.env`:

| Setting name | Environment fallback |
|---|---|
| `oauth.google.client_id` | `GOOGLE_CLIENT_ID` |
| `oauth.google.client_secret` | `GOOGLE_CLIENT_SECRET` |

The store encrypts each value with AES-256-GCM under `SECRET_STORE_KEY`
(32 bytes, hex or base64). Every row has its own random IV and is authenticated
against its setting name, so a ciphertext copied to another setting fails to
decrypt instead of being used in the wrong slot. `SECRET_STORE_KEY_VERSION`
defaults to `1` and is recorded on each row as bookkeeping; the authentication
tag, not the version number, is what decides which key opens a row.

Until the admin portal lands, use the CLI to seed values — it reads the value
from stdin so the secret never appears in the process list or shell history:

```bash
cd server
export SECRET_STORE_KEY=...   # the same key the server runs with
printf '%s' "$GOOGLE_SECRET" | npm run credential -- set oauth.google.client_secret
npm run credential -- list
npm run credential -- delete oauth.google.client_secret
```

### Rotating `SECRET_STORE_KEY`

Rotation works without downtime and without re-saving credentials by hand:

1. Put the **old** key in `SECRET_STORE_KEY_PREVIOUS`, put the **new** key in
   `SECRET_STORE_KEY`, and raise `SECRET_STORE_KEY_VERSION` (optional, but it
   keeps the recorded version meaningful).
2. Restart, then re-encrypt every row:

   ```bash
   cd server
   npm run credential -- rotate
   ```

   Rows also re-encrypt themselves the first time they are read, so sign-in
   keeps working even before the command runs. `rotate` does the whole store at
   once and exits non-zero if any row cannot be rewritten.
3. Remove `SECRET_STORE_KEY_PREVIOUS` and restart. Every row now opens with the
   new key only.

A row that no configured key can open is reported — the server answers the
OAuth endpoints with a JSON 503 and the CLI prints the failing credential —
rather than being treated as absent.

Losing both keys, or replacing `SECRET_STORE_KEY` without keeping the old one in
`SECRET_STORE_KEY_PREVIOUS`, makes stored credentials unreadable. The server
reports the decryption failure rather than silently falling back to the
environment, so a wrong or missing key cannot quietly sign anyone in with
credentials the operator thought they had replaced.

## How it works

- `GET /api/auth/providers` lists the configured providers (name + label
  only, never secrets).
- `GET /api/auth/google` starts the flow: a random `state` is stored in a
  short-lived HttpOnly `SameSite=Lax` cookie and the user is redirected to
  Google.
- `GET /api/auth/google/callback` verifies `state`, exchanges the code for
  tokens, fetches the Google profile, and finds or creates the user:
  an existing linked Google identity signs in as that user; a new one
  creates a user (no password — OAuth only) whose username is derived from
  the Google display name, with a numeric suffix if the name is taken.
- The app's normal JWT is issued and returned in the URL fragment
  (`/#token=<jwt>`) so it never reaches the server or proxy logs.
  The client stores it and proceeds to the lobby.

## Notes

- OAuth users have a `NULL` password hash; password login for such an
  account is rejected with the generic 401 (it has no password to check).
- Linked identities live in the `oauth_accounts` table
  (`provider`, `provider_user_id`, `user_id`). A provider profile without a
  stable account id is rejected (`/#oauth_error=profile_incomplete`) instead of
  being linked, so an id-less profile can never become a shared account.
- Rate limiting: login failures are limited per account + client IP (20 per
  15 minutes), so one person's wrong passwords never lock out everyone else
  sharing a proxy address. A coarser per-IP ceiling (100 failures per 15
  minutes) still bounds spraying attempts across many usernames, and successful
  requests are not counted. Set `TRUST_PROXY` to the proxy hop count (`1` for
  SWAG talking to the app, `2` with Cloudflare Tunnel in front of SWAG) so the
  per-IP ceiling sees real client addresses instead of the proxy's.
