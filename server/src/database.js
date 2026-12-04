/**
 * database.js
 *
 * Sets up and manages the SQLite database using better-sqlite3 (synchronous API).
 * Creates the schema on first run and exposes prepared-statement helpers used
 * by the rest of the server.  The database file is stored in server/data/.
 */

'use strict';

const path = require('path');
const fs = require('fs');
const Database = require('better-sqlite3');

// ── path setup ───────────────────────────────────────────────────────────────

const DATA_DIR = path.join(__dirname, '..', 'data');

// TEST_DB_PATH=':memory:' lets integration tests use an ephemeral in-memory DB.
const DB_PATH = process.env.TEST_DB_PATH || path.join(DATA_DIR, 'lan-games.db');

// Only create the data directory when using a real file (not in-memory).
if (DB_PATH !== ':memory:' && !fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

// ── open database ────────────────────────────────────────────────────────────

const db = new Database(DB_PATH);

// WAL mode gives significantly better write throughput for concurrent readers
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

// ── schema ───────────────────────────────────────────────────────────────────

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id           TEXT    PRIMARY KEY,
    username     TEXT    UNIQUE NOT NULL,
    password_hash TEXT,
    created_at   INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS games (
    id          TEXT    PRIMARY KEY,
    name        TEXT    NOT NULL,
    game_type   TEXT    NOT NULL,
    status      TEXT    NOT NULL DEFAULT 'waiting',
    -- status values: waiting | playing | paused | finished
    created_by  TEXT    NOT NULL REFERENCES users(id),
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL,
    state       TEXT    NOT NULL,   -- JSON-serialised GameState
    config      TEXT    NOT NULL    -- JSON-serialised game config
  );

  CREATE TABLE IF NOT EXISTS game_players (
    game_id    TEXT    NOT NULL REFERENCES games(id) ON DELETE CASCADE,
    user_id    TEXT    NOT NULL REFERENCES users(id),
    joined_at  INTEGER NOT NULL,
    PRIMARY KEY (game_id, user_id)
  );

  CREATE TABLE IF NOT EXISTS oauth_accounts (
    user_id          TEXT    NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider         TEXT    NOT NULL,
    provider_user_id TEXT    NOT NULL,
    created_at       INTEGER NOT NULL,
    UNIQUE (provider, provider_user_id)
  );

  -- Credentials encrypted with AES-256-GCM by src/credential-store.js.
  -- setting_key doubles as the AES-GCM additional authenticated data, so a
  -- ciphertext cannot be moved to a different setting without failing to
  -- decrypt.  key_version records which SECRET_STORE_KEY_VERSION wrote it.
  CREATE TABLE IF NOT EXISTS encrypted_settings (
    setting_key TEXT    PRIMARY KEY,
    key_version INTEGER NOT NULL,
    iv          BLOB    NOT NULL,
    auth_tag    BLOB    NOT NULL,
    ciphertext  BLOB    NOT NULL,
    updated_at  INTEGER NOT NULL
  );
`);

// ── migrate users.password_hash to nullable (OAuth users have no password) ───
// Databases created before OAuth have password_hash NOT NULL.  Rebuild the
// table without the constraint, preserving every row.  Runs once; afterwards
// the PRAGMA check is a no-op and this block does nothing.
//
// Build the replacement under a temporary name and rename it into place LAST:
// renaming the old table aside would make SQLite rewrite the REFERENCES clauses
// in games/game_players to point at the renamed table (PRAGMA foreign_keys = OFF
// does not prevent that), leaving them pointing at a table that no longer exists.
{
  const cols = db.prepare('PRAGMA table_info(users)').all();
  const hashCol = cols.find((c) => c.name === 'password_hash');
  if (hashCol && hashCol.notnull === 1) {
    db.pragma('foreign_keys = OFF');
    try {
      db.exec(`
        BEGIN;
        DROP TABLE IF EXISTS users_new;
        CREATE TABLE users_new (
          id            TEXT    PRIMARY KEY,
          username      TEXT    UNIQUE NOT NULL,
          password_hash TEXT,
          created_at    INTEGER NOT NULL
        );
        INSERT INTO users_new (id, username, password_hash, created_at)
          SELECT id, username, password_hash, created_at FROM users;
        DROP TABLE users;
        ALTER TABLE users_new RENAME TO users;
        COMMIT;
      `);
    } catch (err) {
      try {
        db.exec('ROLLBACK;');
      } catch {
        // Already rolled back — nothing to undo.
      }
      throw err;
    } finally {
      db.pragma('foreign_keys = ON');
    }
    const violations = db.prepare('PRAGMA foreign_key_check').all();
    if (violations.length > 0) {
      throw new Error(`users migration failed foreign-key check: ${JSON.stringify(violations)}`);
    }
  }
}

// ── prepared statements ──────────────────────────────────────────────────────

const stmts = {
  // Users
  insertUser: db.prepare(
    'INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)',
  ),
  getUserById: db.prepare('SELECT * FROM users WHERE id = ?'),
  getUserByName: db.prepare('SELECT * FROM users WHERE username = ?'),

  // OAuth linked accounts
  getOAuthAccount: db.prepare(
    'SELECT * FROM oauth_accounts WHERE provider = ? AND provider_user_id = ?',
  ),
  insertOAuthAccount: db.prepare(
    'INSERT INTO oauth_accounts (user_id, provider, provider_user_id, created_at) VALUES (?, ?, ?, ?)',
  ),

  // Encrypted settings (see credential-store.js)
  getEncryptedSetting: db.prepare('SELECT * FROM encrypted_settings WHERE setting_key = ?'),
  upsertEncryptedSetting: db.prepare(`
    INSERT INTO encrypted_settings (setting_key, key_version, iv, auth_tag, ciphertext, updated_at)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(setting_key) DO UPDATE SET
      key_version = excluded.key_version,
      iv          = excluded.iv,
      auth_tag    = excluded.auth_tag,
      ciphertext  = excluded.ciphertext,
      updated_at  = excluded.updated_at
  `),
  deleteEncryptedSetting: db.prepare('DELETE FROM encrypted_settings WHERE setting_key = ?'),
  listEncryptedSettingKeys: db.prepare(
    'SELECT setting_key FROM encrypted_settings ORDER BY setting_key',
  ),

  // Games
  insertGame: db.prepare(`
    INSERT INTO games (id, name, game_type, status, created_by, created_at, updated_at, state, config)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `),
  updateGame: db.prepare(`
    UPDATE games SET status = ?, updated_at = ?, state = ? WHERE id = ?
  `),
  getGameById: db.prepare('SELECT * FROM games WHERE id = ?'),
  listOpenGames: db.prepare(`
    SELECT g.id, g.name, g.game_type, g.status, g.created_at, g.created_by,
           u.username AS host_username,
           COUNT(gp.user_id) AS player_count
    FROM   games g
    JOIN   users u ON u.id = g.created_by
    LEFT JOIN game_players gp ON gp.game_id = g.id
    WHERE  g.status IN ('waiting', 'playing', 'paused')
    GROUP  BY g.id
    ORDER  BY g.created_at DESC
  `),
  listSavedGamesForUser: db.prepare(`
    SELECT g.id, g.name, g.game_type, g.status, g.created_at, g.updated_at, g.created_by,
           u.username AS host_username,
           (SELECT COUNT(*) FROM game_players gp2 WHERE gp2.game_id = g.id) AS player_count
    FROM   games g
    JOIN   users u           ON u.id = g.created_by
    JOIN   game_players gp   ON gp.game_id = g.id
    WHERE  gp.user_id = ?
    AND    g.status IN ('paused', 'finished')
    ORDER  BY g.updated_at DESC
  `),
  listActiveGamesForUser: db.prepare(`
    SELECT g.id, g.name, g.game_type, g.status, g.created_at, g.updated_at, g.created_by,
           u.username AS host_username,
           (SELECT COUNT(*) FROM game_players gp2 WHERE gp2.game_id = g.id) AS player_count
    FROM   games g
    JOIN   users u           ON u.id = g.created_by
    JOIN   game_players gp   ON gp.game_id = g.id
    WHERE  gp.user_id = ?
    AND    g.status = 'playing'
    ORDER  BY g.updated_at DESC
  `),
  deleteGame: db.prepare('DELETE FROM games WHERE id = ?'),

  // Game players
  addPlayerToGame: db.prepare(
    'INSERT OR IGNORE INTO game_players (game_id, user_id, joined_at) VALUES (?, ?, ?)',
  ),
  removePlayerFromGame: db.prepare('DELETE FROM game_players WHERE game_id = ? AND user_id = ?'),
  getPlayersForGame: db.prepare(`
    SELECT gp.user_id, u.username, gp.joined_at
    FROM   game_players gp
    JOIN   users u ON u.id = gp.user_id
    WHERE  gp.game_id = ?
    ORDER  BY gp.joined_at ASC
  `),
};

// ── public API ───────────────────────────────────────────────────────────────

module.exports = {
  // Expose the raw db connection for transactions
  db,

  // ── users ──

  // passwordHash may be null for OAuth-only users (no local password).
  createUser(id, username, passwordHash) {
    stmts.insertUser.run(id, username, passwordHash, Date.now());
  },

  getUserById(id) {
    return stmts.getUserById.get(id) || null;
  },

  getUserByUsername(username) {
    return stmts.getUserByName.get(username) || null;
  },

  // ── OAuth linked accounts ──

  // Find the user linked to a provider identity, or null.  Used by the
  // OAuth callback to sign an existing linked account back in.
  getUserByOAuth(provider, providerUserId) {
    const row = stmts.getOAuthAccount.get(provider, providerUserId);
    if (!row) return null;
    return stmts.getUserById.get(row.user_id) || null;
  },

  linkOAuthAccount(userId, provider, providerUserId) {
    stmts.insertOAuthAccount.run(userId, provider, providerUserId, Date.now());
  },

  // ── encrypted settings ──

  getEncryptedSetting(name) {
    return stmts.getEncryptedSetting.get(name) || null;
  },

  saveEncryptedSetting(name, keyVersion, iv, authTag, ciphertext) {
    stmts.upsertEncryptedSetting.run(name, keyVersion, iv, authTag, ciphertext, Date.now());
  },

  deleteEncryptedSetting(name) {
    stmts.deleteEncryptedSetting.run(name);
  },

  listEncryptedSettingKeys() {
    return stmts.listEncryptedSettingKeys.all().map((row) => row.setting_key);
  },

  // ── games ──

  createGame(id, name, createdBy, state, config, gameType = 'monopoly') {
    const now = Date.now();
    stmts.insertGame.run(
      id,
      name,
      gameType,
      'waiting',
      createdBy,
      now,
      now,
      JSON.stringify(state),
      JSON.stringify(config),
    );
  },

  updateGame(id, status, state) {
    stmts.updateGame.run(status, Date.now(), JSON.stringify(state), id);
  },

  getGameById(id) {
    const row = stmts.getGameById.get(id);
    if (!row) return null;
    return {
      ...row,
      state: JSON.parse(row.state),
      config: JSON.parse(row.config),
    };
  },

  listOpenGames() {
    return stmts.listOpenGames.all();
  },

  listSavedGamesForUser(userId) {
    return stmts.listSavedGamesForUser.all(userId);
  },

  listActiveGamesForUser(userId) {
    return stmts.listActiveGamesForUser.all(userId);
  },

  deleteGame(id) {
    stmts.deleteGame.run(id);
  },

  // ── game players ──

  addPlayerToGame(gameId, userId) {
    stmts.addPlayerToGame.run(gameId, userId, Date.now());
  },

  removePlayerFromGame(gameId, userId) {
    stmts.removePlayerFromGame.run(gameId, userId);
  },

  getPlayersForGame(gameId) {
    return stmts.getPlayersForGame.all(gameId);
  },
};
