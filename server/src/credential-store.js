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
 * client secret slot, say) without decryption failing.
 *
 * Rotation: SECRET_STORE_KEY encrypts new writes, SECRET_STORE_KEY_PREVIOUS is
 * decrypt-only and exists so a key can be replaced without downtime.  A row
 * that does not open under the current key (or that carries an older
 * SECRET_STORE_KEY_VERSION) is decrypted with the previous key, then
 * immediately re-encrypted under the current key.  Once every row has been
 * read — or `npm run credential -- rotate` has run — the previous key can be
 * removed from the environment.  The version is bookkeeping: the GCM
 * authentication tag, not the version number, decides which key fits, so a
 * rotation works even if the version is not bumped.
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

const KEY_NAME = 'SECRET_STORE_KEY';
const PREVIOUS_KEY_NAME = 'SECRET_STORE_KEY_PREVIOUS';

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
 * Decode a key variable into a 32-byte key.
 * @param {string|undefined|null} raw — hex or base64 key material
 * @param {string} [name] — variable name used in the error message
 * @returns {Buffer|null} null when unset, a Buffer when valid
 * @throws when set but not 32 bytes
 */
function parseKey(raw, name = KEY_NAME) {
  if (raw === undefined || raw === null || String(raw).trim() === '') return null;
  const value = String(raw).trim();
  const key = /^[0-9a-fA-F]{64}$/.test(value)
    ? Buffer.from(value, 'hex')
    : Buffer.from(value, 'base64');
  if (key.length !== KEY_BYTES) {
    throw new CredentialStoreError(
      `${name} must be ${KEY_BYTES} bytes: 64 hex characters or base64 of ${KEY_BYTES} bytes`,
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
  return parseKey(process.env[KEY_NAME], KEY_NAME);
}

function previousKey() {
  return parseKey(process.env[PREVIOUS_KEY_NAME], PREVIOUS_KEY_NAME);
}

/**
 * True when SECRET_STORE_KEY is set and valid.  Throws when it is set but
 * malformed, so a typo surfaces instead of quietly disabling encryption.
 */
function isEnabled() {
  return currentKey() !== null;
}

/**
 * Try to open one row with one key.  Returns null on any failure — a wrong key,
 * a modified ciphertext or a copied-to-another-setting row all look the same
 * here; the caller decides what that means.
 */
function decryptWith(name, row, key) {
  try {
    const decipher = crypto.createDecipheriv(ALGORITHM, key, row.iv);
    decipher.setAAD(Buffer.from(name, 'utf8'));
    decipher.setAuthTag(row.auth_tag);
    return Buffer.concat([decipher.update(row.ciphertext), decipher.final()]).toString('utf8');
  } catch {
    return null;
  }
}

/** Encrypt a value under an explicit key and write it. */
function encryptAndSave(name, plaintext, key, version) {
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  cipher.setAAD(Buffer.from(name, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();

  database.saveEncryptedSetting(name, version, iv, authTag, ciphertext);
}

/**
 * Read one stored credential, re-encrypting it under the current key if it was
 * written under a previous one.  A re-encryption failure is reported rather
 * than thrown: the caller still has the plaintext it asked for.
 * @returns {{value: string, reencrypted: boolean, rotationError?: Error}|null}
 */
function getEntry(name) {
  const row = database.getEncryptedSetting(name);
  if (!row) return null;

  const key = currentKey();
  if (!key) {
    throw new CredentialStoreError(
      `credential "${name}" is stored encrypted, but SECRET_STORE_KEY is not set — cannot decrypt it`,
    );
  }
  const version = currentKeyVersion();

  let value = decryptWith(name, row, key);
  let usedPreviousKey = false;

  if (value === null) {
    // Either the key was replaced (SECRET_STORE_KEY_PREVIOUS still holds the
    // old one) or the row is damaged.  Only the tag can tell us which.
    const previous = previousKey();
    if (previous !== null) {
      value = decryptWith(name, row, previous);
      usedPreviousKey = value !== null;
    }
    if (value === null) {
      throw new CredentialStoreError(
        `credential "${name}" could not be decrypted with ${KEY_NAME}` +
          (previous === null ? '' : ` or ${PREVIOUS_KEY_NAME}`) +
          ': the key does not match the stored row, or the row has been modified',
      );
    }
  }

  const stale = usedPreviousKey || row.key_version !== version;
  if (!stale) return { value, reencrypted: false };

  // Rotation: rewrite the row under the current key and version so the previous
  // key can be retired.  A failure here does not deny the caller its value.
  try {
    encryptAndSave(name, value, key, version);
  } catch (err) {
    return { value, reencrypted: false, rotationError: err };
  }
  return { value, reencrypted: true };
}

/**
 * Decrypt a stored credential.
 * @param {string} name — setting name, e.g. "oauth.google.client_id"
 * @returns {string|null} null when nothing is stored under that name
 * @throws when the row exists but no configured key can decrypt it
 */
function get(name) {
  const entry = getEntry(name);
  if (!entry) return null;
  if (entry.rotationError) {
    console.error(
      `[credentials] "${name}" was read with ${PREVIOUS_KEY_NAME} but could not be re-encrypted: ` +
        entry.rotationError.message,
    );
  }
  return entry.value;
}

/**
 * Encrypt and store (or replace) a credential under the current key.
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

  encryptAndSave(name, value, key, currentKeyVersion());
}

/**
 * Re-encrypt every stored credential under the current key and version, so a
 * previous key can be removed without waiting for each credential to be read.
 * @returns {{name: string, key_version: number, reencrypted: boolean}[]}
 * @throws CredentialStoreError when a row cannot be decrypted or rewritten
 */
function rotate() {
  if (!currentKey()) {
    throw new CredentialStoreError('SECRET_STORE_KEY is not set — nothing to rotate to');
  }
  const version = currentKeyVersion();
  const results = [];
  const failures = [];

  for (const name of names()) {
    const entry = getEntry(name);
    results.push({ name, key_version: version, reencrypted: entry.reencrypted });
    if (entry.rotationError) failures.push(`${name}: ${entry.rotationError.message}`);
  }

  if (failures.length > 0) {
    throw new CredentialStoreError(
      `re-encrypted ${results.length - failures.length} of ${results.length} credentials; failed:\n  ` +
        failures.join('\n  '),
    );
  }
  return results;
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
  rotate,
  remove,
  names,
};
