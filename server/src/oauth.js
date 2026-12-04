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
 * Only providers whose client id and secret are available are enabled.
 * Credentials come from the encrypted store (credential-store.js) first, then
 * from <PROVIDER>_CLIENT_ID / <PROVIDER>_CLIENT_SECRET environment variables.
 * Both are read lazily (per call) so /api/auth/providers always reflects the
 * current configuration, a credential saved at runtime applies without a
 * restart, and tests can change either.
 *
 * Redirect base: PUBLIC_URL if set, otherwise the request's own protocol
 * and host.  Behind a reverse proxy (SWAG / Cloudflare Tunnel) the app
 * sees plain http:// internally, so PUBLIC_URL is the correct setting
 * for a public deployment.
 */

'use strict';

const crypto = require('crypto');
const credentials = require('./credential-store');

/**
 * Raised when a provider's profile has no usable stable user id.  Linking an
 * identity needs the id the provider assigns to the account; without one there
 * is nothing to link against, and every such profile would collide on the same
 * "undefined" identity and share one account.
 */
class InvalidProfileError extends Error {
  constructor(message) {
    super(message);
    this.name = 'InvalidProfileError';
  }
}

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
        providerUserId: profile.sub ? String(profile.sub) : null,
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

// Where each provider's credentials live in the encrypted store.
const CREDENTIAL_NAMES = {
  google: { clientId: 'oauth.google.client_id', clientSecret: 'oauth.google.client_secret' },
};

/**
 * Client credentials for a provider: the encrypted store first, the matching
 * environment variables as the fallback for installations that still configure
 * OAuth that way.  The store wins when both are set, so a credential saved at
 * runtime takes effect without changing (or forgetting) the container env.
 */
function getClientCredentials(name) {
  const settingNames = CREDENTIAL_NAMES[name];
  const storedId = settingNames ? credentials.get(settingNames.clientId) : null;
  const storedSecret = settingNames ? credentials.get(settingNames.clientSecret) : null;
  const envPrefix = name.toUpperCase();
  return {
    clientId: storedId || process.env[`${envPrefix}_CLIENT_ID`] || null,
    clientSecret: storedSecret || process.env[`${envPrefix}_CLIENT_SECRET`] || null,
  };
}

/**
 * Return the provider config plus its credentials, or null if the provider
 * is unknown or has no client id / secret configured.
 */
function getProvider(name) {
  const config = PROVIDERS[name];
  if (!config) return null;
  const { clientId, clientSecret } = getClientCredentials(name);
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

/**
 * Normalise a provider profile and refuse one that carries no stable user id.
 * "undefined" / "null" strings are rejected too: a buggy normaliser that
 * stringifies a missing field must not turn into a shared account.
 */
function normalizeProfile(provider, raw) {
  const profile = provider.normalize(raw);
  const id = profile && profile.providerUserId;
  if (typeof id !== 'string' || id.trim() === '' || id === 'undefined' || id === 'null') {
    throw new InvalidProfileError(
      `${provider.name} returned a profile without a stable account id — refusing to create or link an identity`,
    );
  }
  return { ...profile, providerUserId: id.trim() };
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
  return normalizeProfile(provider, await res.json());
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
  InvalidProfileError,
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
