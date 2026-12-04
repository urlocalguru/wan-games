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
(32 bytes, hex or base64; `SECRET_STORE_KEY_VERSION` defaults to `1`). Every
row has its own random IV and is authenticated against its setting name, so a
ciphertext copied to another setting fails to decrypt instead of being used in
the wrong slot.

Until the admin portal lands, use the CLI to seed values — it reads the value
from stdin so the secret never appears in the process list or shell history:

```bash
cd server
export SECRET_STORE_KEY=...   # the same key the server runs with
printf '%s' "$GOOGLE_SECRET" | npm run credential -- set oauth.google.client_secret
npm run credential -- list
npm run credential -- delete oauth.google.client_secret
```

Losing `SECRET_STORE_KEY` makes stored credentials unreadable. The server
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
  (`provider`, `provider_user_id`, `user_id`).
- The auth rate limiter counts per IP as the app sees it; behind a reverse
  proxy all users share the proxy's IP unless `trust proxy` is configured
  (not changed in this pass).
