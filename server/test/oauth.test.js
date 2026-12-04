/**
 * oauth.test.js
 *
 * Unit tests for the OAuth2 helpers in src/oauth.js (provider config,
 * redirect URI, authorize URL, username derivation).  These are pure
 * functions — no database, no network — so they run in the fast unit suite.
 * The full flow (start/callback/find-or-create) is covered by the
 * integration test in test/integration/oauth.test.js.
 */

'use strict';

const oauth = require('../src/oauth');

const GOOGLE_ENV = ['GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET'];
let savedEnv = {};

beforeEach(() => {
  savedEnv = {};
  for (const key of [...GOOGLE_ENV, 'PUBLIC_URL']) {
    savedEnv[key] = process.env[key];
    delete process.env[key];
  }
});

afterEach(() => {
  for (const key of Object.keys(savedEnv)) {
    if (savedEnv[key] === undefined) delete process.env[key];
    else process.env[key] = savedEnv[key];
  }
});

function setGoogleEnv() {
  process.env.GOOGLE_CLIENT_ID = 'test-google-client-id';
  process.env.GOOGLE_CLIENT_SECRET = 'test-google-client-secret';
}

function fakeReq() {
  return {
    protocol: 'http',
    get: (name) => (name.toLowerCase() === 'host' ? 'localhost:3000' : undefined),
  };
}

describe('getConfiguredProviders', () => {
  test('returns [] when Google is not configured', () => {
    expect(oauth.getConfiguredProviders()).toEqual([]);
  });

  test('returns only Google when it is configured', () => {
    setGoogleEnv();
    expect(oauth.getConfiguredProviders()).toEqual([{ name: 'google', label: 'Google' }]);
  });

  test('returns [] when only the client id is set (secret missing)', () => {
    process.env.GOOGLE_CLIENT_ID = 'test-google-client-id';
    expect(oauth.getConfiguredProviders()).toEqual([]);
  });

  test('never leaks secrets', () => {
    setGoogleEnv();
    const json = JSON.stringify(oauth.getConfiguredProviders());
    expect(json).not.toContain('test-google-client-secret');
    expect(json).not.toContain('test-google-client-id');
  });
});

describe('getProvider', () => {
  test('returns null for an unknown provider', () => {
    expect(oauth.getProvider('twitch')).toBeNull();
  });

  test('returns null for Google when it is not configured', () => {
    expect(oauth.getProvider('google')).toBeNull();
  });

  test('returns the Google config with credentials when configured', () => {
    setGoogleEnv();
    const p = oauth.getProvider('google');
    expect(p).not.toBeNull();
    expect(p.name).toBe('google');
    expect(p.label).toBe('Google');
    expect(p.clientId).toBe('test-google-client-id');
    expect(p.authorizeUrl).toContain('accounts.google.com');
  });
});

describe('getRedirectUri', () => {
  test('uses PUBLIC_URL when set', () => {
    process.env.PUBLIC_URL = 'https://games.example.com/';
    expect(oauth.getRedirectUri(fakeReq(), 'google')).toBe(
      'https://games.example.com/api/auth/google/callback',
    );
  });

  test('falls back to the request protocol and host', () => {
    expect(oauth.getRedirectUri(fakeReq(), 'google')).toBe(
      'http://localhost:3000/api/auth/google/callback',
    );
  });
});

describe('buildAuthorizeUrl', () => {
  test('includes client_id, redirect_uri, response_type=code, scope and state', () => {
    setGoogleEnv();
    process.env.PUBLIC_URL = 'https://games.example.com';
    const provider = oauth.getProvider('google');
    const url = new URL(oauth.buildAuthorizeUrl(provider, fakeReq(), 'state-123'));
    expect(url.origin + url.pathname).toBe('https://accounts.google.com/o/oauth2/v2/auth');
    expect(url.searchParams.get('client_id')).toBe('test-google-client-id');
    expect(url.searchParams.get('redirect_uri')).toBe(
      'https://games.example.com/api/auth/google/callback',
    );
    expect(url.searchParams.get('response_type')).toBe('code');
    expect(url.searchParams.get('scope')).toBe('openid email profile');
    expect(url.searchParams.get('state')).toBe('state-123');
  });
});

describe('deriveUsername', () => {
  const notTaken = () => false;

  test('uses the display name as-is when it is valid and free', () => {
    expect(oauth.deriveUsername('Alice', notTaken)).toBe('Alice');
  });

  test('strips characters the username rule forbids', () => {
    expect(oauth.deriveUsername('Alice!@# Smith', notTaken)).toBe('Alice Smith');
  });

  test('appends a numeric suffix when the name is taken', () => {
    const isTaken = (name) => name === 'Alice' || name === 'Alice1';
    expect(oauth.deriveUsername('Alice', isTaken)).toBe('Alice2');
  });

  test('falls back to Player when the display name yields nothing usable', () => {
    expect(oauth.deriveUsername('!!!', notTaken)).toBe('Player');
    expect(oauth.deriveUsername('', notTaken)).toBe('Player');
    expect(oauth.deriveUsername(null, notTaken)).toBe('Player');
  });

  test('falls back to Player when the name is too short', () => {
    expect(oauth.deriveUsername('A', notTaken)).toBe('Player');
  });

  test('caps the username at 24 characters', () => {
    const name = oauth.deriveUsername('A'.repeat(40), notTaken);
    expect(name).toHaveLength(24);
  });

  test('keeps a suffixed username within 24 characters', () => {
    const long = 'B'.repeat(24);
    const taken = new Set([long, `${'B'.repeat(23)}1`]);
    const name = oauth.deriveUsername(long, (n) => taken.has(n));
    expect(name.length).toBeLessThanOrEqual(24);
    expect(name).toBe(`${'B'.repeat(23)}2`);
  });
});

describe('sanitizeUsername', () => {
  test('collapses whitespace and trims', () => {
    expect(oauth.sanitizeUsername('  Alice   Smith  ')).toBe('Alice Smith');
  });
});
