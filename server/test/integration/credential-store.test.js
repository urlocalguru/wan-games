/**
 * credential-store.test.js — integration tests for the AES-256-GCM credential
 * store and the OAuth wiring that reads from it.
 *
 * These live in the integration suite because the store is backed by the SQLite
 * database (the unit suite never touches one).  The key and the credentials are
 * read per call, so each case can change the environment mid-run.
 */

'use strict';

const crypto = require('crypto');
const { startServer, stopServer } = require('./helpers/server');

const KEY_HEX = crypto.randomBytes(32).toString('hex');
const OTHER_KEY_BASE64 = crypto.randomBytes(32).toString('base64');

let server;
let store;
let database;
let oauth;

const MANAGED_ENV = [
  'SECRET_STORE_KEY',
  'SECRET_STORE_KEY_VERSION',
  'SECRET_STORE_KEY_PREVIOUS',
  'GOOGLE_CLIENT_ID',
  'GOOGLE_CLIENT_SECRET',
];

let savedEnv;

beforeAll(async () => {
  server = await startServer();
  store = require('../../src/credential-store');
  database = require('../../src/database');
  oauth = require('../../src/oauth');
}, 15_000);

afterAll(async () => {
  await stopServer(server);
}, 10_000);

function clearStoredCredentials() {
  database.db.exec('DELETE FROM encrypted_settings');
}

beforeEach(() => {
  savedEnv = {};
  for (const key of MANAGED_ENV) {
    savedEnv[key] = process.env[key];
    delete process.env[key];
  }
  clearStoredCredentials();
});

afterEach(() => {
  clearStoredCredentials();
  for (const key of MANAGED_ENV) {
    if (savedEnv[key] === undefined) delete process.env[key];
    else process.env[key] = savedEnv[key];
  }
});

// ── key parsing ──────────────────────────────────────────────────────────────

describe('parseKey', () => {
  test('returns null when no key is configured', () => {
    expect(store.parseKey(undefined)).toBeNull();
    expect(store.parseKey(null)).toBeNull();
    expect(store.parseKey('')).toBeNull();
    expect(store.parseKey('   ')).toBeNull();
  });

  test('accepts 64 hex characters', () => {
    expect(store.parseKey(KEY_HEX).toString('hex')).toBe(KEY_HEX);
  });

  test('accepts base64 of 32 bytes', () => {
    expect(store.parseKey(OTHER_KEY_BASE64).length).toBe(32);
  });

  test('rejects a key of the wrong length', () => {
    expect(() => store.parseKey('abc')).toThrow(/32 bytes/);
    expect(() => store.parseKey(crypto.randomBytes(16).toString('hex'))).toThrow(/32 bytes/);
  });
});

// ── disabled store ───────────────────────────────────────────────────────────

describe('with SECRET_STORE_KEY unset', () => {
  test('is disabled, reads nothing and refuses writes', () => {
    expect(store.isEnabled()).toBe(false);
    expect(store.get('oauth.google.client_id')).toBeNull();
    expect(() => store.set('oauth.google.client_id', 'secret')).toThrow(/SECRET_STORE_KEY/);
  });

  test('reports a malformed key instead of silently disabling', () => {
    process.env.SECRET_STORE_KEY = 'not-a-key';
    expect(() => store.isEnabled()).toThrow(/32 bytes/);
  });
});

// ── round trip ───────────────────────────────────────────────────────────────

describe('with SECRET_STORE_KEY set', () => {
  beforeEach(() => {
    process.env.SECRET_STORE_KEY = KEY_HEX;
  });

  test('stores, reads back and replaces a value', () => {
    expect(store.get('oauth.google.client_id')).toBeNull();

    store.set('oauth.google.client_id', 'first-value');
    expect(store.get('oauth.google.client_id')).toBe('first-value');

    store.set('oauth.google.client_id', 'second-value');
    expect(store.get('oauth.google.client_id')).toBe('second-value');
    expect(store.names()).toEqual(['oauth.google.client_id']);
  });

  test('removes a value and lists the remaining names', () => {
    store.set('oauth.google.client_id', 'id-value');
    store.set('oauth.google.client_secret', 'secret-value');
    expect(store.names()).toEqual(['oauth.google.client_id', 'oauth.google.client_secret']);

    store.remove('oauth.google.client_secret');
    expect(store.get('oauth.google.client_secret')).toBeNull();
    expect(store.names()).toEqual(['oauth.google.client_id']);
    expect(() => store.remove('oauth.google.client_secret')).not.toThrow();
  });

  test('writes ciphertext, not the plaintext, with a fresh IV each time', () => {
    const plaintext = 'super-secret-client-id';
    store.set('oauth.google.client_id', plaintext);
    const first = database.getEncryptedSetting('oauth.google.client_id');

    expect(first.ciphertext.includes(Buffer.from(plaintext))).toBe(false);
    expect(first.iv.length).toBe(12);
    expect(first.auth_tag.length).toBe(16);
    expect(first.key_version).toBe(1);

    store.set('oauth.google.client_id', plaintext);
    const second = database.getEncryptedSetting('oauth.google.client_id');
    expect(second.iv.equals(first.iv)).toBe(false);
    expect(second.ciphertext.equals(first.ciphertext)).toBe(false);
  });

  test('refuses an empty value', () => {
    expect(() => store.set('oauth.google.client_id', '')).toThrow(/non-empty/);
  });

  test('fails to decrypt when the ciphertext is tampered with', () => {
    store.set('oauth.google.client_id', 'value');
    const row = database.getEncryptedSetting('oauth.google.client_id');
    const tampered = Buffer.from(row.ciphertext);
    tampered[0] ^= 0xff;
    database.saveEncryptedSetting(
      'oauth.google.client_id',
      row.key_version,
      row.iv,
      row.auth_tag,
      tampered,
    );

    expect(() => store.get('oauth.google.client_id')).toThrow();
  });

  test('fails to decrypt with a different key', () => {
    store.set('oauth.google.client_id', 'value');
    process.env.SECRET_STORE_KEY = OTHER_KEY_BASE64;
    expect(() => store.get('oauth.google.client_id')).toThrow();
  });

  test('fails to decrypt when the key is removed', () => {
    store.set('oauth.google.client_id', 'value');
    delete process.env.SECRET_STORE_KEY;
    expect(() => store.get('oauth.google.client_id')).toThrow(/SECRET_STORE_KEY is not set/);
  });

  test('binds a ciphertext to its setting name', () => {
    store.set('oauth.google.client_id', 'value');
    const row = database.getEncryptedSetting('oauth.google.client_id');
    // Copy the exact bytes into another setting, as a database-level mistake
    // or tamper would.
    database.saveEncryptedSetting(
      'oauth.google.client_secret',
      row.key_version,
      row.iv,
      row.auth_tag,
      row.ciphertext,
    );

    expect(store.get('oauth.google.client_id')).toBe('value');
    expect(() => store.get('oauth.google.client_secret')).toThrow();
  });
});

// ── key rotation ─────────────────────────────────────────────────────────────

describe('SECRET_STORE_KEY rotation', () => {
  const NEW_KEY_HEX = crypto.randomBytes(32).toString('hex');

  test('a version bump alone re-encrypts rows written under the same key', () => {
    process.env.SECRET_STORE_KEY = KEY_HEX;
    store.set('oauth.google.client_id', 'value');
    const before = database.getEncryptedSetting('oauth.google.client_id');
    expect(before.key_version).toBe(1);

    process.env.SECRET_STORE_KEY_VERSION = '2';
    expect(store.get('oauth.google.client_id')).toBe('value');

    const after = database.getEncryptedSetting('oauth.google.client_id');
    expect(after.key_version).toBe(2);
    expect(after.ciphertext.equals(before.ciphertext)).toBe(false);
    // Already rewritten, so it reads without any previous key.
    expect(store.get('oauth.google.client_id')).toBe('value');
  });

  test('rotates to a new key through SECRET_STORE_KEY_PREVIOUS and can retire it', () => {
    process.env.SECRET_STORE_KEY = KEY_HEX;
    store.set('oauth.google.client_secret', 'old-secret');

    process.env.SECRET_STORE_KEY = NEW_KEY_HEX;
    process.env.SECRET_STORE_KEY_VERSION = '2';
    process.env.SECRET_STORE_KEY_PREVIOUS = KEY_HEX;

    expect(store.get('oauth.google.client_secret')).toBe('old-secret');
    expect(database.getEncryptedSetting('oauth.google.client_secret').key_version).toBe(2);

    // The old key can go: the row was rewritten under the new one on read.
    delete process.env.SECRET_STORE_KEY_PREVIOUS;
    expect(store.get('oauth.google.client_secret')).toBe('old-secret');
  });

  test('re-encrypts a stale row once, not on every read', () => {
    process.env.SECRET_STORE_KEY = KEY_HEX;
    store.set('oauth.google.client_id', 'value');

    process.env.SECRET_STORE_KEY = NEW_KEY_HEX;
    process.env.SECRET_STORE_KEY_PREVIOUS = KEY_HEX;

    expect(store.get('oauth.google.client_id')).toBe('value');
    const afterFirstRead = database.getEncryptedSetting('oauth.google.client_id');
    expect(store.get('oauth.google.client_id')).toBe('value');
    const afterSecondRead = database.getEncryptedSetting('oauth.google.client_id');

    expect(afterSecondRead.ciphertext.equals(afterFirstRead.ciphertext)).toBe(true);
    expect(afterSecondRead.iv.equals(afterFirstRead.iv)).toBe(true);
  });

  test('a key swap without a version bump still rotates', () => {
    process.env.SECRET_STORE_KEY = KEY_HEX;
    store.set('oauth.google.client_id', 'value');

    process.env.SECRET_STORE_KEY = NEW_KEY_HEX;
    process.env.SECRET_STORE_KEY_PREVIOUS = KEY_HEX;
    expect(store.get('oauth.google.client_id')).toBe('value');

    delete process.env.SECRET_STORE_KEY_PREVIOUS;
    expect(store.get('oauth.google.client_id')).toBe('value');
  });

  test('rotate() rewrites every stored credential in one pass', () => {
    process.env.SECRET_STORE_KEY = KEY_HEX;
    store.set('oauth.google.client_id', 'id-value');
    store.set('oauth.google.client_secret', 'secret-value');

    process.env.SECRET_STORE_KEY = NEW_KEY_HEX;
    process.env.SECRET_STORE_KEY_VERSION = '3';
    process.env.SECRET_STORE_KEY_PREVIOUS = KEY_HEX;

    const results = store.rotate();
    expect(results.map((result) => result.name)).toEqual([
      'oauth.google.client_id',
      'oauth.google.client_secret',
    ]);
    expect(results.every((result) => result.reencrypted)).toBe(true);
    expect(results.every((result) => result.key_version === 3)).toBe(true);

    delete process.env.SECRET_STORE_KEY_PREVIOUS;
    expect(store.get('oauth.google.client_id')).toBe('id-value');
    expect(store.get('oauth.google.client_secret')).toBe('secret-value');
  });

  test('rotate() reports a row that no configured key can open', () => {
    process.env.SECRET_STORE_KEY = KEY_HEX;
    store.set('oauth.google.client_id', 'value');

    process.env.SECRET_STORE_KEY = NEW_KEY_HEX;
    process.env.SECRET_STORE_KEY_PREVIOUS = crypto.randomBytes(32).toString('hex');

    expect(() => store.rotate()).toThrow(/could not be decrypted/);
    expect(() => store.get('oauth.google.client_id')).toThrow(/could not be decrypted/);
  });

  test('names SECRET_STORE_KEY_PREVIOUS when that variable is malformed', () => {
    process.env.SECRET_STORE_KEY = KEY_HEX;
    store.set('oauth.google.client_id', 'value');

    process.env.SECRET_STORE_KEY = NEW_KEY_HEX;
    process.env.SECRET_STORE_KEY_PREVIOUS = 'not-a-key';

    expect(() => store.get('oauth.google.client_id')).toThrow(
      /SECRET_STORE_KEY_PREVIOUS must be 32 bytes/,
    );
  });
});

// ── OAuth wiring ─────────────────────────────────────────────────────────────

describe('OAuth credentials from the store', () => {
  test('configures Google from the store with no environment variables', async () => {
    process.env.SECRET_STORE_KEY = KEY_HEX;
    store.set('oauth.google.client_id', 'stored-client-id');
    store.set('oauth.google.client_secret', 'stored-client-secret');

    expect(oauth.getConfiguredProviders()).toEqual([{ name: 'google', label: 'Google' }]);

    const res = await server.api.get('/api/auth/google').expect(302);
    const url = new URL(res.headers.location);
    expect(url.searchParams.get('client_id')).toBe('stored-client-id');
  });

  test('the stored value wins over the environment', () => {
    process.env.SECRET_STORE_KEY = KEY_HEX;
    process.env.GOOGLE_CLIENT_ID = 'env-client-id';
    process.env.GOOGLE_CLIENT_SECRET = 'env-client-secret';
    store.set('oauth.google.client_id', 'stored-client-id');

    expect(oauth.getProvider('google').clientId).toBe('stored-client-id');
    // Not stored, so the environment still supplies the secret.
    expect(oauth.getProvider('google').clientSecret).toBe('env-client-secret');
  });

  test('falls back to the environment when the store is empty', () => {
    process.env.GOOGLE_CLIENT_ID = 'env-client-id';
    process.env.GOOGLE_CLIENT_SECRET = 'env-client-secret';
    expect(oauth.getProvider('google').clientId).toBe('env-client-id');
  });

  test('a stored secret without a key breaks loudly instead of using env', async () => {
    process.env.SECRET_STORE_KEY = KEY_HEX;
    store.set('oauth.google.client_id', 'stored-client-id');
    delete process.env.SECRET_STORE_KEY;
    process.env.GOOGLE_CLIENT_ID = 'env-client-id';
    process.env.GOOGLE_CLIENT_SECRET = 'env-client-secret';

    expect(() => oauth.getProvider('google')).toThrow(/SECRET_STORE_KEY is not set/);
  });
});

// ── HTTP behaviour when credentials cannot be decrypted ──────────────────────

describe('OAuth endpoints when stored credentials cannot be decrypted', () => {
  beforeEach(() => {
    process.env.SECRET_STORE_KEY = KEY_HEX;
    store.set('oauth.google.client_id', 'stored-client-id');
    store.set('oauth.google.client_secret', 'stored-client-secret');
  });

  async function expectJson503(path) {
    const res = await server.api.get(path);
    expect(res.status).toBe(503);
    expect(res.headers['content-type']).toMatch(/application\/json/);
    expect(typeof res.body.error).toBe('string');
    expect(res.body.error).toMatch(/unavailable/i);
    return res;
  }

  test('answers 503 JSON on every OAuth endpoint when the key is missing', async () => {
    delete process.env.SECRET_STORE_KEY;

    await expectJson503('/api/auth/providers');
    await expectJson503('/api/auth/google');
    // The callback is an async handler: before the wrapper this throw was an
    // unhandled rejection that terminated the process.
    await expectJson503('/api/auth/google/callback?code=x&state=y');
  });

  test('answers 503 JSON when the key does not match the stored rows', async () => {
    process.env.SECRET_STORE_KEY = OTHER_KEY_BASE64;
    await expectJson503('/api/auth/providers');
    await expectJson503('/api/auth/google');
    await expectJson503('/api/auth/google/callback?code=x&state=y');
  });

  test('answers 503 JSON when the key is malformed', async () => {
    process.env.SECRET_STORE_KEY = 'not-a-key';
    await expectJson503('/api/auth/google');
  });

  test('never leaks the decryption detail or key material to the caller', async () => {
    delete process.env.SECRET_STORE_KEY;
    const res = await expectJson503('/api/auth/providers');
    expect(res.body.error).not.toMatch(/SECRET_STORE_KEY is not set/);
    expect(JSON.stringify(res.body)).not.toContain('stored-client-secret');
  });

  test('serves the provider list again once the key is back', async () => {
    delete process.env.SECRET_STORE_KEY;
    await expectJson503('/api/auth/providers');

    process.env.SECRET_STORE_KEY = KEY_HEX;
    const res = await server.api.get('/api/auth/providers').expect(200);
    expect(res.body.providers).toEqual([{ name: 'google', label: 'Google' }]);
  });
});
