/**
 * migration.test.js — upgrading a pre-OAuth database.
 *
 * The users-table rebuild only runs against a database created before
 * password_hash became nullable, and every other test database is created
 * fresh with the new schema, so without this file the migration is only ever
 * exercised in production.  Each case builds an old-schema file, loads
 * src/database.js in a child process (a fresh module instance bound to that
 * file), and asserts the migrated schema, rows and foreign keys.
 */

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const Database = require('better-sqlite3');

const DATABASE_MODULE = path.join(__dirname, '..', '..', 'src', 'database.js');

/** Build a database with the pre-OAuth schema (password_hash NOT NULL). */
function buildPreOAuthDatabase(dbPath) {
  const db = new Database(dbPath);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  db.exec(`
    CREATE TABLE users (
      id            TEXT    PRIMARY KEY,
      username      TEXT    UNIQUE NOT NULL,
      password_hash TEXT    NOT NULL,
      created_at    INTEGER NOT NULL
    );

    CREATE TABLE games (
      id          TEXT    PRIMARY KEY,
      name        TEXT    NOT NULL,
      game_type   TEXT    NOT NULL,
      status      TEXT    NOT NULL DEFAULT 'waiting',
      created_by  TEXT    NOT NULL REFERENCES users(id),
      created_at  INTEGER NOT NULL,
      updated_at  INTEGER NOT NULL,
      state       TEXT    NOT NULL,
      config      TEXT    NOT NULL
    );

    CREATE TABLE game_players (
      game_id    TEXT    NOT NULL REFERENCES games(id) ON DELETE CASCADE,
      user_id    TEXT    NOT NULL REFERENCES users(id),
      joined_at  INTEGER NOT NULL,
      PRIMARY KEY (game_id, user_id)
    );
  `);
  db.prepare('INSERT INTO users VALUES (?, ?, ?, ?)').run('u1', 'Alice', '$2b$12$hash', 1);
  db.prepare('INSERT INTO users VALUES (?, ?, ?, ?)').run('u2', 'Bob', '$2b$12$hash', 2);
  db.prepare('INSERT INTO games VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)').run(
    'g1',
    'Game',
    'monopoly',
    'waiting',
    'u1',
    10,
    10,
    '{}',
    '{}',
  );
  db.prepare('INSERT INTO game_players VALUES (?, ?, ?)').run('g1', 'u2', 20);
  db.close();
}

/**
 * Start the server's database module against dbPath in a child process.
 * With createOAuthUser, also exercise what the migration exists for: an
 * OAuth-only user (NULL password) with a linked account, plus a new game.
 */
function migrate(dbPath, { createOAuthUser = true } = {}) {
  const setup = createOAuthUser
    ? `
      database.createUser('u3', 'Carol', null);
      database.linkOAuthAccount('u3', 'google', 'google-3');
      database.createGame('g2', 'Second', 'u3', {}, {});
    `
    : '';

  const script = `
    'use strict';
    const database = require(${JSON.stringify(DATABASE_MODULE)});
    const db = database.db;
    ${setup}
    const out = {
      hashNotNull: db.prepare('PRAGMA table_info(users)').all()
        .find((c) => c.name === 'password_hash').notnull,
      users: db.prepare('SELECT COUNT(*) AS n FROM users').get().n,
      games: db.prepare('SELECT COUNT(*) AS n FROM games').get().n,
      players: db.prepare('SELECT COUNT(*) AS n FROM game_players').get().n,
      gamesFkParents: db.prepare('PRAGMA foreign_key_list(games)').all().map((f) => f.table).sort(),
      playersFkParents: db.prepare('PRAGMA foreign_key_list(game_players)').all().map((f) => f.table).sort(),
      violations: db.prepare('PRAGMA foreign_key_check').all().length,
      oauthUser: (database.getUserByOAuth('google', 'google-3') || {}).username || null,
      leftoverTables: ['users_old', 'users_new'].filter((name) =>
        db.prepare('SELECT 1 FROM sqlite_master WHERE name = ?').get(name),
      ),
    };
    process.stdout.write(JSON.stringify(out));
  `;

  const stdout = execFileSync(process.execPath, ['-e', script], {
    cwd: path.join(__dirname, '..', '..'),
    env: { ...process.env, TEST_DB_PATH: dbPath, JWT_SECRET: 'test-secret' },
    encoding: 'utf8',
  });
  return JSON.parse(stdout);
}

describe('users table migration (pre-OAuth database)', () => {
  let dir;
  let dbPath;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lan-games-migration-'));
    dbPath = path.join(dir, 'lan-games.db');
    buildPreOAuthDatabase(dbPath);
  });

  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  test('keeps every row and leaves foreign keys pointing at users', () => {
    const result = migrate(dbPath);

    expect(result.hashNotNull).toBe(0);
    expect(result.users).toBe(3);
    expect(result.games).toBe(2);
    expect(result.players).toBe(1);
    expect(result.gamesFkParents).toEqual(['users']);
    expect(result.playersFkParents).toEqual(['games', 'users']);
    expect(result.violations).toBe(0);
    expect(result.leftoverTables).toEqual([]);
  });

  test('supports an OAuth-only user and game creation after the upgrade', () => {
    const result = migrate(dbPath);
    expect(result.oauthUser).toBe('Carol');
    expect(result.games).toBe(2);
  });

  test('is a no-op on the next start', () => {
    migrate(dbPath);
    const second = migrate(dbPath, { createOAuthUser: false });

    expect(second.hashNotNull).toBe(0);
    expect(second.users).toBe(3);
    expect(second.games).toBe(2);
    expect(second.players).toBe(1);
    expect(second.violations).toBe(0);
    expect(second.leftoverTables).toEqual([]);
  });
});
