/**
 * oauth.js
 *
 * Generic OAuth2 authorization-code flow for social login (no Passport).
 * Providers are plain config entries in PROVIDERS — adding a new provider
 * is a single config entry plus its CLIENT_ID / CLIENT_SECRET env vars.
 *
 * Only Google is wired up in this first pass.  Twitch and Discord are
 * added later as entries in PROVIDERS (plus a login button and docs).
 *
 * Only providers whose CLIENT_ID and CLIENT_SECRET are set are enabled.
 * Env vars are read lazily (per call) so the /api/auth/providers endpoint
 * always reflects the current configuration and tests can set/unset them.
 *
 * Redirect base: PUBLIC_URL if set, otherwise the request's own protocol
 * and host.  Behind a reverse proxy (SWAG / Cloudflare Tunnel) the app
 * sees plain http:// internally, so PUBLIC_URL is the correct setting
 * for a public deployment.
 */

'use strict';

const crypto = require('crypto');

// ── provider configs ─────────────────────────────────────────────────────────
// Each entry:
//   label            — display name shown on the login button
//   authorizeUrl     — provider's authorization endpoint
//   tokenUrl         — provider's token endpoint
//   userinfoUrl      — provider's profile endpoint
//   scopes           — OAuth scopes requested
//   authorizeParams  — extra query params for the authorize URL (optional)
//   userinfoHeaders  — headers for the userinfo call (accessToken, clientId)
//   normalize        — turns the provider profile into
//                      { providerUserId, displayName, email }
// The stable user id is Google `sub` (Twitch/Discord use `id`).
const PROVIDERS = {
  google: {
    label: 'Google',
    authorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
    tokenUrl: 'https://oauth2.googleapis.com/token',
    userinfoUrl: 'https://openidconnect.googleapis.com/v1/userinfo',
    scopes: ['openid', 'email', 'profile'],
    authorizeParams: { prompt: 'select_account' },
    userinfoHeaders: (accessToken) => ({ Authorization: `Bearer ${accessToken}` }),
    normalize(profile) {
      return {
        providerUserId: String(profile.sub),
        displayName: profile.name || profile.email || 'Google User',
        email: profile.email || null,
      };
    },
  },
  // Twitch and Discord are added later as entries here, e.g.:
  //   twitch:  { label: 'Twitch',  authorizeUrl: 'https://id.twitch.tv/oauth2/authorize', ... }
  //   discord: { label: 'Discord', authorizeUrl: 'https://discord.com/oauth2/authorize', ... }
};

// ── provider lookup ──────────────────────────────────────────────────────────

/**
 * Return the provider config plus its credentials, or null if the provider
 * is unknown or its CLIENT_ID / CLIENT_SECRET are not set.
 */
function getProvider(name) {
  const config = PROVIDERS[name];
  if (!config) return null;
  const clientId = process.env[`${name.toUpperCase()}_CLIENT_ID`];
  const clientSecret = process.env[`${name.toUpperCase()}_CLIENT_SECRET`];
  if (!clientId || !clientSecret) return null;
  return { name, ...config, clientId, clientSecret };
}

/**
 * Public provider list for GET /api/auth/providers — name + label only,
 * never secrets.  Only providers with credentials configured are listed.
 */
function getConfiguredProviders() {
  return Object.keys(PROVIDERS)
    .map((name) => getProvider(name))
    .filter(Boolean)
    .map(({ name, label }) => ({ name, label }));
}

// ── redirect URI ─────────────────────────────────────────────────────────────

/**
 * The redirect URI registered with the provider.  Must match exactly what
 * was configured in the provider's developer console, including the
 * /api/auth/<provider>/callback path.
 */
function getRedirectUri(req, providerName) {
  const publicUrl = (process.env.PUBLIC_URL || '').replace(/\/$/, '');
  const base = publicUrl || `${req.protocol}://${req.get('host')}`;
  return `${base}/api/auth/${providerName}/callback`;
}

// ── authorization-code flow ──────────────────────────────────────────────────

function generateState() {
  return crypto.randomBytes(32).toString('hex');
}

function buildAuthorizeUrl(provider, req, state) {
  const params = new URLSearchParams({
    client_id: provider.clientId,
    redirect_uri: getRedirectUri(req, provider.name),
    response_type: 'code',
    scope: provider.scopes.join(' '),
    state,
    ...(provider.authorizeParams || {}),
  });
  return `${provider.authorizeUrl}?${params.toString()}`;
}

async function exchangeCode(provider, req, code) {
  const body = new URLSearchParams({
    client_id: provider.clientId,
    client_secret: provider.clientSecret,
    code,
    grant_type: 'authorization_code',
    redirect_uri: getRedirectUri(req, provider.name),
  });
  // globalThis.fetch is the Node 18+ global fetch, referenced via globalThis
  // so tests can stub it and ESLint stays happy.
  // eslint-disable-next-line n/no-unsupported-features/node-builtins -- fetch is a global in Node 18+; the rule is conservative about it.
  const res = await globalThis.fetch(provider.tokenUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(`token exchange failed (${res.status}): ${text.slice(0, 200)}`);
  }
  return res.json();
}

async function fetchProfile(provider, accessToken) {
  const headers = provider.userinfoHeaders
    ? provider.userinfoHeaders(accessToken, provider.clientId)
    : { Authorization: `Bearer ${accessToken}` };
  // eslint-disable-next-line n/no-unsupported-features/node-builtins -- fetch is a global in Node 18+; the rule is conservative about it.
  const res = await globalThis.fetch(provider.userinfoUrl, { headers });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(`userinfo fetch failed (${res.status}): ${text.slice(0, 200)}`);
  }
  return provider.normalize(await res.json());
}

// ── username derivation ──────────────────────────────────────────────────────

/**
 * Strip anything the app's username rule forbids (letters, numbers, spaces,
 * hyphens, underscores), collapse whitespace, trim.  Returns '' when nothing
 * usable remains.
 */
function sanitizeUsername(name) {
  return String(name || '')
    .replace(/[^a-zA-Z0-9_\- ]+/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Derive a unique username from a provider display name.
 * isTaken(username) -> boolean.  Falls back to 'Player' when the display
 * name yields nothing usable (or is shorter than 2 chars), then appends a
 * numeric suffix (1, 2, ...) until the name is free.  Always 2–24 chars.
 */
function deriveUsername(displayName, isTaken) {
  let base = sanitizeUsername(displayName).slice(0, 24);
  if (base.length < 2) base = 'Player';
  let candidate = base;
  let n = 1;
  while (isTaken(candidate)) {
    const suffix = String(n);
    candidate = base.slice(0, 24 - suffix.length) + suffix;
    n += 1;
    if (n > 10000) throw new Error('could not derive a unique username');
  }
  return candidate;
}

module.exports = {
  PROVIDERS,
  getProvider,
  getConfiguredProviders,
  getRedirectUri,
  generateState,
  buildAuthorizeUrl,
  exchangeCode,
  fetchProfile,
  sanitizeUsername,
  deriveUsername,
};
