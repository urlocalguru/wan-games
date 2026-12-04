/**
 * oauth.routes.js
 *
 * OAuth2 social-login endpoints (Google only in this first pass).
 *
 *   GET /api/auth/providers             — list configured providers
 *   GET /api/auth/:provider              — start the OAuth flow
 *   GET /api/auth/:provider/callback     — provider redirect target
 *
 * Flow: start generates a random `state`, stores it in a short-lived
 * HttpOnly SameSite=Lax cookie, and redirects to the provider.  The
 * callback verifies the state, exchanges the code for tokens, fetches the
 * profile, finds or creates the user, and issues the app's normal JWT.
 * The JWT is returned in the URL fragment (/#token=<jwt>) so it is never
 * sent to the server or written to proxy logs.  Errors redirect to
 * /#oauth_error=<code>.
 */

'use strict';

const express = require('express');
const { v4: uuidv4 } = require('uuid');
const auth = require('../auth');
const database = require('../database');
const oauth = require('../oauth');

const router = express.Router();

// The state cookie lives only for the few minutes the user spends on the
// provider's sign-in page.
const STATE_COOKIE = 'oauth_state';
const STATE_MAX_AGE_SECONDS = 10 * 60;

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      // Malformed percent-encoding — skip the pair.  Throwing here would take
      // the process down: this router's callback handler is async and Express 4
      // does not forward rejected promises to the error handler.
    }
  }
  return out;
}

function cookieAttrs(req, maxAgeSeconds) {
  const attrs = ['HttpOnly', 'Path=/', 'SameSite=Lax', `Max-Age=${maxAgeSeconds}`];
  // Secure when the request arrived over https — directly, or via the
  // reverse proxy's X-Forwarded-Proto (SWAG sets it).  Plain http on the
  // LAN leaves the flag off so the cookie still works there.
  const isHttps = req.secure || req.get('x-forwarded-proto') === 'https';
  if (isHttps) attrs.push('Secure');
  return attrs.join('; ');
}

function setStateCookie(req, res, state) {
  res.setHeader(
    'Set-Cookie',
    `${STATE_COOKIE}=${encodeURIComponent(state)}; ${cookieAttrs(req, STATE_MAX_AGE_SECONDS)}`,
  );
}

function clearStateCookie(req, res) {
  res.setHeader('Set-Cookie', `${STATE_COOKIE}=; ${cookieAttrs(req, 0)}`);
}

function errorRedirect(req, res, code) {
  clearStateCookie(req, res);
  return res.redirect(`/#oauth_error=${encodeURIComponent(code)}`);
}

// ── GET /api/auth/providers ─────────────────────────────────────────────────

router.get('/providers', (_req, res) => {
  res.json({ providers: oauth.getConfiguredProviders() });
});

// ── GET /api/auth/:provider ─────────────────────────────────────────────────

router.get('/:provider', (req, res) => {
  const provider = oauth.getProvider(req.params.provider);
  if (!provider) {
    return res.status(404).json({ error: 'OAuth provider not configured' });
  }
  const state = oauth.generateState();
  setStateCookie(req, res, state);
  return res.redirect(oauth.buildAuthorizeUrl(provider, req, state));
});

// ── GET /api/auth/:provider/callback ───────────────────────────────────────

router.get('/:provider/callback', async (req, res) => {
  const provider = oauth.getProvider(req.params.provider);
  if (!provider) {
    return res.status(404).json({ error: 'OAuth provider not configured' });
  }

  const { code, state, error } = req.query;

  if (error) {
    return errorRedirect(req, res, `provider_${String(error).slice(0, 64)}`);
  }
  if (!code || typeof code !== 'string') {
    return errorRedirect(req, res, 'missing_code');
  }

  try {
    const cookies = parseCookies(req);
    const expectedState = cookies[STATE_COOKIE];
    if (!state || !expectedState || state !== expectedState) {
      return errorRedirect(req, res, 'state_mismatch');
    }

    const tokens = await oauth.exchangeCode(provider, req, code);
    if (!tokens || !tokens.access_token) {
      return errorRedirect(req, res, 'token_exchange_failed');
    }
    const profile = await oauth.fetchProfile(provider, tokens.access_token);

    // Find-or-create: an existing linked account signs in as that user;
    // a new provider identity creates a user (null password — OAuth only)
    // and links the account.
    let user = database.getUserByOAuth(provider.name, profile.providerUserId);
    if (!user) {
      const username = oauth.deriveUsername(profile.displayName, (name) =>
        Boolean(database.getUserByUsername(name)),
      );
      const id = uuidv4();
      try {
        database.createUser(id, username, null);
        database.linkOAuthAccount(id, provider.name, profile.providerUserId);
        user = { id, username };
      } catch (dbErr) {
        if (dbErr.code === 'SQLITE_CONSTRAINT_UNIQUE') {
          // Lost a race (the identity was linked, or the derived username
          // was taken, between the check and the insert).  Re-read once.
          user = database.getUserByOAuth(provider.name, profile.providerUserId);
          if (!user) return errorRedirect(req, res, 'account_create_failed');
        } else {
          throw dbErr;
        }
      }
    }

    const token = auth.generateToken({ id: user.id, username: user.username });
    clearStateCookie(req, res);
    // Fragment, not a query param: the token never reaches the server or
    // proxy logs on the redirect.
    return res.redirect(`/#token=${encodeURIComponent(token)}`);
  } catch (err) {
    console.error(`[oauth] ${provider.name} callback error:`, err);
    return errorRedirect(req, res, 'oauth_failed');
  }
});

module.exports = router;
