/**
 * rate-limits.js
 *
 * Auth rate limits that survive a reverse proxy.
 *
 * The app originally limited every auth endpoint by client IP alone.  Behind
 * SWAG / Cloudflare Tunnel the app sees one proxy address, so that was a single
 * shared budget: twenty wrong passwords anywhere locked out every user on the
 * tunnel for fifteen minutes.
 *
 * Two limits replace it:
 *   - login: keyed on the account being attacked (username + client IP), so one
 *     person's failures never consume a neighbour's budget.
 *   - every auth endpoint: a much coarser per-IP ceiling that still bounds
 *     spraying one IP across many usernames.
 *
 * Successful requests are not counted (201/2xx/3xx), so ordinary sign-ins and
 * registrations never reach either limit.
 *
 * The IP part is `req.ip`, which is only the real client when the hop count is
 * configured (see TRUST_PROXY in app.js).  ipKeyGenerator() normalises IPv6
 * addresses the way express-rate-limit expects.
 */

'use strict';

const { rateLimit, ipKeyGenerator } = require('express-rate-limit');

const WINDOW_MS = 15 * 60 * 1000;
// Failed attempts per username per client IP before that combination is locked.
const LOGIN_MAX = 20;
// Failed attempts per client IP across login, register and the OAuth callback.
const IP_MAX = 100;

const MESSAGE = { error: 'Too many attempts, please try again later' };

function clientIp(req) {
  return ipKeyGenerator(req.ip);
}

/**
 * Key for the login limiter: the account the attempt targets, scoped to the
 * client IP.  Usernames are case-insensitive in this app, so 'Alice' and
 * ' alice' share one budget.
 */
function loginKey(req) {
  const username = req.body && typeof req.body.username === 'string' ? req.body.username : '';
  return `${clientIp(req)}|${username.trim().toLowerCase()}`;
}

/**
 * Build the limiters for one server instance.
 * @returns {{loginLimiter: Function, ipLimiter: Function}}
 */
function createAuthLimiters() {
  const shared = {
    windowMs: WINDOW_MS,
    standardHeaders: true,
    legacyHeaders: false,
    skipSuccessfulRequests: true,
    message: MESSAGE,
  };
  return {
    loginLimiter: rateLimit({ ...shared, limit: LOGIN_MAX, keyGenerator: loginKey }),
    ipLimiter: rateLimit({ ...shared, limit: IP_MAX, keyGenerator: clientIp }),
  };
}

module.exports = {
  createAuthLimiters,
  loginKey,
  clientIp,
  WINDOW_MS,
  LOGIN_MAX,
  IP_MAX,
};
