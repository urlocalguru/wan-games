/**
 * auth-rate-limit.test.js — the login limiter must not be one shared budget for
 * everyone behind a reverse proxy.
 *
 * The limiters are exercised on a small Express app rather than through
 * createServer(), because the integration environment runs with NODE_ENV=test,
 * where the real server deliberately mounts no limiters.
 */

'use strict';

const express = require('express');
const request = require('supertest');

const { createAuthLimiters, loginKey, LOGIN_MAX, IP_MAX } = require('../../src/rate-limits');

function buildApp() {
  const app = express();
  // As TRUST_PROXY=1 does in app.js: the tests arrive through one proxy hop
  // and carry the client address in X-Forwarded-For.
  app.set('trust proxy', 1);
  app.use(express.json());
  const { loginLimiter, ipLimiter } = createAuthLimiters();
  app.post('/login', loginLimiter, ipLimiter, (req, res) => {
    const ok = req.body.password === 'right';
    res.status(ok ? 200 : 401).json({ ok });
  });
  return app;
}

function attempt(app, username, password = 'wrong', ip = '203.0.113.7') {
  return request(app).post('/login').set('X-Forwarded-For', ip).send({ username, password });
}

describe('auth rate limiting behind a shared proxy address', () => {
  test('one account hitting its limit does not lock out another on the same IP', async () => {
    const app = buildApp();

    for (let i = 0; i < LOGIN_MAX; i += 1) {
      await attempt(app, 'alice').expect(401);
    }
    // Alice is now locked for this window...
    await attempt(app, 'alice').expect(429);

    // ...but Bob, arriving from the same proxy address, is unaffected.
    await attempt(app, 'bob').expect(401);
    await attempt(app, 'bob', 'right').expect(200);
  });

  test('the limit follows the account, case and surrounding space included', async () => {
    const app = buildApp();

    for (let i = 0; i < LOGIN_MAX; i += 1) {
      await attempt(app, i % 2 === 0 ? 'Alice' : '  alice ').expect(401);
    }
    await attempt(app, 'ALICE').expect(429);
    await attempt(app, 'mallory').expect(401);
  });

  test('successful sign-ins never consume the budget', async () => {
    const app = buildApp();

    for (let i = 0; i < LOGIN_MAX + 10; i += 1) {
      await attempt(app, 'alice', 'right').expect(200);
    }
  });

  test('the per-IP ceiling still bounds attempts spread across many usernames', async () => {
    const app = buildApp();

    for (let i = 0; i < IP_MAX; i += 1) {
      await attempt(app, `spray-${i}`).expect(401);
    }
    await attempt(app, 'spray-final').expect(429);

    // A different address keeps its own ceiling.
    await attempt(app, 'spray-final', 'wrong', '198.51.100.4').expect(401);
  });

  test('loginKey scopes the key to the client IP and the normalised username', () => {
    const keyFor = (username, ip) => loginKey({ ip, body: { username } });

    expect(keyFor('Alice', '203.0.113.7')).toBe(keyFor('  alice ', '203.0.113.7'));
    expect(keyFor('alice', '203.0.113.7')).not.toBe(keyFor('alice', '198.51.100.4'));
    expect(keyFor(undefined, '203.0.113.7')).toBe(keyFor('', '203.0.113.7'));
  });
});
