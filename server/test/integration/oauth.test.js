/**
 * oauth.test.js — integration tests for Google OAuth login.
 *
 * Covers the providers endpoint, the start/callback flow (with fetch
 * stubbed to simulate Google), state-mismatch rejection, find-or-create
 * by OAuth identity, and username-collision suffixing.
 *
 * Google is the only provider wired up in this pass; an unknown provider
 * (e.g. twitch) must 404.
 */

'use strict';

const { startServer, stopServer } = require('./helpers/server');

let server;

beforeAll(async () => {
  server = await startServer();
}, 15_000);
afterAll(async () => {
  await stopServer(server);
}, 10_000);

beforeEach(() => {
  const db = require('../../src/database');
  db.db.exec(
    'DELETE FROM game_players; DELETE FROM games; DELETE FROM oauth_accounts; DELETE FROM users;',
  );
});

// ── Google env vars + fetch stub ─────────────────────────────────────────────

const GOOGLE_ENV = {
  GOOGLE_CLIENT_ID: 'test-google-client-id',
  GOOGLE_CLIENT_SECRET: 'test-google-client-secret',
};

let savedEnv = {};
// The Google profile the stubbed userinfo endpoint returns.  Tests mutate
// sub/name to simulate different Google users.
let mockProfile = { sub: 'google-123', name: 'Alice', email: 'alice@example.com' };

function setGoogleEnv() {
  for (const [k, v] of Object.entries(GOOGLE_ENV)) process.env[k] = v;
}

function clearGoogleEnv() {
  for (const k of Object.keys(GOOGLE_ENV)) delete process.env[k];
}

function installFetchStub() {
  jest.spyOn(global, 'fetch').mockImplementation(async (url) => {
    const u = String(url);
    if (u.includes('oauth2.googleapis.com/token')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          access_token: 'fake-access-token',
          token_type: 'Bearer',
          expires_in: 3600,
        }),
        text: async () => '',
      };
    }
    if (u.includes('openidconnect.googleapis.com/v1/userinfo')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ ...mockProfile }),
        text: async () => '',
      };
    }
    throw new Error(`unexpected fetch: ${u}`);
  });
}

beforeEach(() => {
  savedEnv = {};
  for (const k of Object.keys(GOOGLE_ENV)) {
    savedEnv[k] = process.env[k];
  }
  setGoogleEnv();
  mockProfile = { sub: 'google-123', name: 'Alice', email: 'alice@example.com' };
  installFetchStub();
});

afterEach(() => {
  jest.restoreAllMocks();
  for (const k of Object.keys(GOOGLE_ENV)) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
});

// ── helpers ──────────────────────────────────────────────────────────────────

/** Start the Google flow; returns { state, cookie, location }. */
async function startOAuth(provider = 'google') {
  const res = await server.api.get(`/api/auth/${provider}`).expect(302);
  const location = res.headers.location;
  const setCookie = res.headers['set-cookie'] || [];
  const state = new URL(location).searchParams.get('state');
  const cookie = Array.isArray(setCookie) && setCookie.length > 0 ? setCookie[0].split(';')[0] : '';
  return { state, cookie, location };
}

/** Complete the callback with a matching state + cookie; returns the redirect. */
async function callback({ state, cookie, code = 'fake-code' }) {
  return server.api
    .get(`/api/auth/google/callback?code=${code}&state=${state}`)
    .set('Cookie', cookie)
    .expect(302);
}

function tokenFromRedirect(location) {
  expect(location.startsWith('/#token=')).toBe(true);
  return decodeURIComponent(location.split('#token=')[1]);
}

async function register(username, password = 'pass1234') {
  const res = await server.api.post('/api/auth/register').send({ username, password }).expect(201);
  return res.body;
}

// ── providers endpoint ───────────────────────────────────────────────────────

describe('GET /api/auth/providers', () => {
  test('lists Google when it is configured', async () => {
    const res = await server.api.get('/api/auth/providers').expect(200);
    expect(res.body.providers).toEqual([{ name: 'google', label: 'Google' }]);
  });

  test('lists nothing when Google is not configured', async () => {
    clearGoogleEnv();
    const res = await server.api.get('/api/auth/providers').expect(200);
    expect(res.body.providers).toEqual([]);
  });

  test('never leaks client secrets', async () => {
    const res = await server.api.get('/api/auth/providers').expect(200);
    expect(JSON.stringify(res.body)).not.toContain('test-google-client-secret');
  });
});

// ── start route ──────────────────────────────────────────────────────────────

describe('GET /api/auth/:provider', () => {
  test('redirects to Google with a state param and sets a state cookie', async () => {
    const { state, cookie, location } = await startOAuth();
    expect(location).toContain('accounts.google.com/o/oauth2/v2/auth');
    const url = new URL(location);
    expect(url.searchParams.get('client_id')).toBe('test-google-client-id');
    expect(url.searchParams.get('response_type')).toBe('code');
    expect(url.searchParams.get('state')).toBe(state);
    expect(state).toBeTruthy();
    expect(cookie).toMatch(/^oauth_state=/);
  });

  test('returns 404 when the provider is not configured', async () => {
    clearGoogleEnv();
    await server.api.get('/api/auth/google').expect(404);
  });

  test('returns 404 for a provider that is not wired up (twitch)', async () => {
    await server.api.get('/api/auth/twitch').expect(404);
  });
});

// ── callback ─────────────────────────────────────────────────────────────────

describe('GET /api/auth/:provider/callback', () => {
  test('creates the user on first Google sign-in and returns a JWT in the fragment', async () => {
    const { state, cookie } = await startOAuth();
    const res = await callback({ state, cookie });
    const token = tokenFromRedirect(res.headers.location);

    const me = await server.api
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(200);
    expect(me.body.username).toBe('Alice');
    expect(typeof me.body.id).toBe('string');
  });

  test('signs the same Google identity back in as the same user', async () => {
    const first = await startOAuth();
    const res1 = await callback(first);
    const token1 = tokenFromRedirect(res1.headers.location);
    const me1 = await server.api
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${token1}`)
      .expect(200);

    const second = await startOAuth();
    const res2 = await callback(second);
    const token2 = tokenFromRedirect(res2.headers.location);
    const me2 = await server.api
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${token2}`)
      .expect(200);

    expect(me2.body.id).toBe(me1.body.id);
    expect(me2.body.username).toBe(me1.body.username);
  });

  test('suffixes the username when the Google display name is taken', async () => {
    await register('Alice');
    // A different Google user who also displays as "Alice".
    mockProfile = { sub: 'google-999', name: 'Alice', email: 'alice2@example.com' };

    const { state, cookie } = await startOAuth();
    const res = await callback({ state, cookie });
    const token = tokenFromRedirect(res.headers.location);
    const me = await server.api
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(200);
    expect(me.body.username).toBe('Alice1');
  });

  test('rejects a state mismatch', async () => {
    const { cookie } = await startOAuth();
    const res = await server.api
      .get('/api/auth/google/callback?code=fake-code&state=wrong-state')
      .set('Cookie', cookie)
      .expect(302);
    expect(res.headers.location).toBe('/#oauth_error=state_mismatch');
  });

  test('rejects a callback with no state cookie', async () => {
    const { state } = await startOAuth();
    const res = await server.api
      .get(`/api/auth/google/callback?code=fake-code&state=${state}`)
      .expect(302);
    expect(res.headers.location).toBe('/#oauth_error=state_mismatch');
  });

  test('rejects a callback with a missing code', async () => {
    const { state, cookie } = await startOAuth();
    const res = await server.api
      .get(`/api/auth/google/callback?state=${state}`)
      .set('Cookie', cookie)
      .expect(302);
    expect(res.headers.location).toBe('/#oauth_error=missing_code');
  });

  test('an OAuth-only user cannot sign in with a password', async () => {
    const { state, cookie } = await startOAuth();
    const res = await callback({ state, cookie });
    const token = tokenFromRedirect(res.headers.location);
    const me = await server.api
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(200);

    // The account exists but has no password — password login must 401,
    // not 500.
    await server.api
      .post('/api/auth/login')
      .send({ username: me.body.username, password: 'anything123' })
      .expect(401);
  });

  test('rejects a profile with no stable user id instead of linking "undefined"', async () => {
    mockProfile = { name: 'Ghost', email: 'ghost@example.com' };

    const { state, cookie } = await startOAuth();
    const res = await callback({ state, cookie });
    expect(res.headers.location).toBe('/#oauth_error=profile_incomplete');

    const db = require('../../src/database');
    expect(db.db.prepare('SELECT COUNT(*) AS n FROM oauth_accounts').get().n).toBe(0);
    expect(db.db.prepare('SELECT COUNT(*) AS n FROM users').get().n).toBe(0);
  });

  test('two id-less profiles never share an account, and a real one still signs in', async () => {
    const db = require('../../src/database');

    mockProfile = {};
    const first = await startOAuth();
    expect((await callback(first)).headers.location).toBe('/#oauth_error=profile_incomplete');

    mockProfile = { name: 'Someone Else', sub: null };
    const second = await startOAuth();
    expect((await callback(second)).headers.location).toBe('/#oauth_error=profile_incomplete');

    expect(db.db.prepare('SELECT COUNT(*) AS n FROM oauth_accounts').get().n).toBe(0);
    expect(db.db.prepare('SELECT COUNT(*) AS n FROM users').get().n).toBe(0);

    mockProfile = { sub: 'google-777', name: 'Robin', email: 'robin@example.com' };
    const third = await startOAuth();
    const token = tokenFromRedirect((await callback(third)).headers.location);
    const me = await server.api
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(200);
    expect(me.body.username).toBe('Robin');
  });
});
