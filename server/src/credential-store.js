/**
 * credential-store.js
 *
 * AES-256-GCM encryption for credentials kept in the SQLite database.
 * OAuth client ids and secrets are the first users; the admin-editable
 * settings that replace the environment variables come later.
 *
 * Key material comes from SECRET_STORE_KEY — 32 bytes as 64 hex characters or
 * base64.  Without it the store is disabled: reads return null and writes
 * throw.  An installation that still configures OAuth through environment
 * variables therefore keeps working unchanged.
 *
 * Every row is bound to its setting name with AES-GCM additional authenticated
 * data, so a ciphertext cannot be moved to another setting (a client id into a
 * client secret slot, say) without decryption failing.  key_version records
 * which key encrypted the row; a rotation writes new rows under the new version
 * and re-encrypts the old ones.
 *
 * Reads and writes fail loudly when a stored credential cannot be decrypted.
 * Silently falling back to the environment on a wrong key would sign users in
 * with credentials the operator thought they had replaced.
 */

'use strict';

const crypto = require('crypto');
const database = require('./database');

const ALGORITHM = 'aes-256-gcm';
const KEY_BYTES = 32;
// 12 is the nonce length GCM is specified for; randomBytes per write.
const IV_BYTES = 12;

/**
 * Raised when credentials cannot be read or written: SECRET_STORE_KEY missing,
 * malformed or mismatched, a key-version mismatch, or a ciphertext that fails
 * authentication.  Routes translate it into a JSON 503 so a misconfigured key
 * shows up as configuration trouble rather than an HTML 500 (or, on an async
 * handler, an unhandled rejection).
 */
class CredentialStoreError extends Error {
  constructor(message) {
    super(message);
    this.name = 'CredentialStoreError';
  }
}

/**
 * Decode SECRET_STORE_KEY into a 32-byte key.
 * @param {string|undefined|null} raw — hex or base64 key material
 * @returns {Buffer|null} null when unset, a Buffer when valid
 * @throws when set but not 32 bytes
 */
function parseKey(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === '') return null;
  const value = String(raw).trim();
  const key = /^[0-9a-fA-F]{64}$/.test(value)
    ? Buffer.from(value, 'hex')
    : Buffer.from(value, 'base64');
  if (key.length !== KEY_BYTES) {
    throw new CredentialStoreError(
      `SECRET_STORE_KEY must be ${KEY_BYTES} bytes: 64 hex characters or base64 of ${KEY_BYTES} bytes`,
    );
  }
  return key;
}

// Read per call, like the provider credentials: SECRET_STORE_KEY_VERSION can be
// raised without touching code, and tests can change the key mid-run.
function currentKeyVersion() {
  const version = Number(process.env.SECRET_STORE_KEY_VERSION);
  return Number.isInteger(version) && version > 0 ? version : 1;
}

function currentKey() {
  return parseKey(process.env.SECRET_STORE_KEY);
}

/**
 * True when SECRET_STORE_KEY is set and valid.  Throws when it is set but
 * malformed, so a typo surfaces instead of quietly disabling encryption.
 */
function isEnabled() {
  return currentKey() !== null;
}

/**
 * Decrypt a stored credential.
 * @param {string} name — setting name, e.g. "oauth.google.client_id"
 * @returns {string|null} null when nothing is stored under that name
 * @throws when the row exists but the key is missing, of another version, or
 *         cannot authenticate the ciphertext
 */
function get(name) {
  const row = database.getEncryptedSetting(name);
  if (!row) return null;

  const key = currentKey();
  if (!key) {
    throw new CredentialStoreError(
      `credential "${name}" is stored encrypted, but SECRET_STORE_KEY is not set — cannot decrypt it`,
    );
  }
  if (row.key_version !== currentKeyVersion()) {
    throw new CredentialStoreError(
      `credential "${name}" was encrypted with key version ${row.key_version}, ` +
        `but SECRET_STORE_KEY_VERSION is ${currentKeyVersion()} — run the key rotation`,
    );
  }

  try {
    const decipher = crypto.createDecipheriv(ALGORITHM, key, row.iv);
    decipher.setAAD(Buffer.from(name, 'utf8'));
    decipher.setAuthTag(row.auth_tag);
    const plaintext = Buffer.concat([decipher.update(row.ciphertext), decipher.final()]);
    return plaintext.toString('utf8');
  } catch {
    throw new CredentialStoreError(
      `credential "${name}" could not be decrypted: SECRET_STORE_KEY does not match the key that ` +
        'stored it, or the stored row has been modified',
    );
  }
}

/**
 * Encrypt and store (or replace) a credential.
 * @param {string} name — setting name
 * @param {string} value — plaintext, non-empty
 * @throws when the store is not configured or the value is empty
 */
function set(name, value) {
  const key = currentKey();
  if (!key) {
    throw new CredentialStoreError(
      'SECRET_STORE_KEY is not set — cannot store encrypted credentials',
    );
  }
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error('credential values must be non-empty strings');
  }

  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  cipher.setAAD(Buffer.from(name, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();

  database.saveEncryptedSetting(name, currentKeyVersion(), iv, authTag, ciphertext);
}

/**
 * Remove a stored credential.  Removing an absent name is a no-op.
 * @param {string} name
 */
function remove(name) {
  database.deleteEncryptedSetting(name);
}

/**
 * Names of every stored credential, sorted.  Never returns values.
 * @returns {string[]}
 */
function names() {
  return database.listEncryptedSettingKeys();
}

module.exports = {
  CredentialStoreError,
  parseKey,
  isEnabled,
  get,
  set,
  remove,
  names,
};
