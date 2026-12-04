/**
 * credentials.js — manage credentials in the encrypted store.
 *
 *   npm run credential -- list
 *   npm run credential -- set <name>      (value read from stdin)
 *   npm run credential -- rotate          (re-encrypt everything under the current key)
 *   npm run credential -- delete <name>
 *
 * The value is read from stdin rather than argv so secrets never land in shell
 * history or the process list:
 *
 *   printf '%s' "$GOOGLE_SECRET" | npm run credential -- set oauth.google.client_secret
 *
 * SECRET_STORE_KEY must be set to the same key the server runs with.  Until the
 * admin portal lands, this is how credentials get into the store.
 *
 * Rotating SECRET_STORE_KEY: set the new key in SECRET_STORE_KEY, put the old
 * one in SECRET_STORE_KEY_PREVIOUS, then run `rotate`.  Every row is rewritten
 * under the new key; after that SECRET_STORE_KEY_PREVIOUS can be removed.
 */

'use strict';

const store = require('../src/credential-store');

const USAGE = `Usage:
  npm run credential -- list
  npm run credential -- set <name>      (value read from stdin)
  npm run credential -- rotate          (re-encrypt everything under SECRET_STORE_KEY)
  npm run credential -- delete <name>

Names currently used: oauth.google.client_id, oauth.google.client_secret`;

function readValueFromStdin() {
  return new Promise((resolve, reject) => {
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
      data += chunk;
    });
    process.stdin.on('end', () => resolve(data.replace(/\r?\n$/, '')));
    process.stdin.on('error', reject);
  });
}

async function main() {
  const [command, name] = process.argv.slice(2);

  if (command === 'list') {
    const stored = store.names();
    if (stored.length === 0) {
      console.log('No credentials stored.');
      return;
    }
    for (const settingName of stored) console.log(settingName);
    return;
  }

  if (command === 'set') {
    if (!name) {
      console.error(USAGE);
      process.exitCode = 1;
      return;
    }
    if (process.stdin.isTTY) {
      console.error(
        'Refusing to read the value from a terminal — pipe it in instead:\n' +
          `  printf '%s' "$SECRET" | npm run credential -- set ${name}`,
      );
      process.exitCode = 1;
      return;
    }
    const value = await readValueFromStdin();
    if (!value) {
      console.error('No value on stdin.');
      process.exitCode = 1;
      return;
    }
    store.set(name, value);
    console.log(`Stored ${name}.`);
    return;
  }

  if (command === 'rotate') {
    const results = store.rotate();
    if (results.length === 0) {
      console.log('No credentials stored — nothing to rotate.');
      return;
    }
    const rewritten = results.filter((result) => result.reencrypted).length;
    console.log(
      `Re-encrypted ${rewritten} of ${results.length} credentials under ` +
        `SECRET_STORE_KEY version ${results[0].key_version}.`,
    );
    if (rewritten === results.length) {
      console.log(
        'Every stored credential now opens with the current key; ' +
          'SECRET_STORE_KEY_PREVIOUS can be removed.',
      );
    }
    return;
  }

  if (command === 'delete') {
    if (!name) {
      console.error(USAGE);
      process.exitCode = 1;
      return;
    }
    store.remove(name);
    console.log(`Deleted ${name} (if it existed).`);
    return;
  }

  console.error(USAGE);
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(err.message);
  process.exitCode = 1;
});
