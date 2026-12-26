'use strict';
// Daily backup of the Turso (libSQL) database to one JSON bundle.
// If BACKUP_ENCRYPTION_KEY is set, the bundle is encrypted (scrypt + AES-256-GCM) because it
// contains customer phone numbers and password hashes.
//
// Usage:  TURSO_DATABASE_URL=... TURSO_AUTH_TOKEN=... [BACKUP_ENCRYPTION_KEY=...] node scripts/backup.js [outDir]

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// Transient tables (sessions, rate limits, OTPs, idempotency keys) are deliberately left out.
const TABLES = ['users', 'bills', 'work_activity'];
const FORMAT_VERSION = 1;

function encryptBundle(plainText, passphrase) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(passphrase, salt, 32);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([cipher.update(plainText, 'utf8'), cipher.final()]);
  return JSON.stringify({
    v: FORMAT_VERSION, alg: 'aes-256-gcm', kdf: 'scrypt',
    salt: salt.toString('base64'), iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'), data: data.toString('base64'),
  });
}

function decryptBundle(envelopeText, passphrase) {
  const env = JSON.parse(envelopeText);
  if (env.v !== FORMAT_VERSION || env.alg !== 'aes-256-gcm') throw new Error('Unknown backup format');
  const key = crypto.scryptSync(passphrase, Buffer.from(env.salt, 'base64'), 32);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(env.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(env.tag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(env.data, 'base64')), decipher.final()]).toString('utf8');
}

async function runBackup({ url, authToken, passphrase, outDir }) {
  const { createClient } = require('@libsql/client');
  const db = createClient({ url, authToken });
  try {
    const bundle = { format: FORMAT_VERSION, created_at: new Date().toISOString(), tables: {} };
    const counts = {};
    for (const table of TABLES) {
      const { rows } = await db.execute(`SELECT * FROM ${table}`);   // table names are fixed above
      bundle.tables[table] = rows.map((r) => ({ ...r }));
      counts[table] = rows.length;
    }
    const plain = JSON.stringify(bundle);
    const sha256 = crypto.createHash('sha256').update(plain).digest('hex');
    const stamp = bundle.created_at.replace(/[:.]/g, '-');
    fs.mkdirSync(outDir, { recursive: true });
    const file = path.join(outDir, `kalyani-backup-${stamp}.json${passphrase ? '.enc' : ''}`);
    const payload = passphrase ? encryptBundle(plain, passphrase) : plain;
    fs.writeFileSync(file, payload, { mode: 0o600 });

    // Read the file back and check it before calling the backup good.
    const readBack = passphrase ? decryptBundle(fs.readFileSync(file, 'utf8'), passphrase) : fs.readFileSync(file, 'utf8');
    if (crypto.createHash('sha256').update(readBack).digest('hex') !== sha256) {
      throw new Error('Backup verification failed: file does not match what was read from the database');
    }
    return { file, counts, sha256, encrypted: Boolean(passphrase) };
  } finally {
    db.close();
  }
}

async function main() {
  const url = (process.env.TURSO_DATABASE_URL || '').trim();
  if (!url) throw new Error('TURSO_DATABASE_URL is not set');
  const authToken = (process.env.TURSO_AUTH_TOKEN || '').trim() || undefined;
  const passphrase = (process.env.BACKUP_ENCRYPTION_KEY || '').trim() || '';
  if (passphrase && passphrase.length < 16) throw new Error('BACKUP_ENCRYPTION_KEY must be at least 16 characters');
  const outDir = path.resolve(process.argv[2] || 'backups');
  const result = await runBackup({ url, authToken, passphrase, outDir });
  console.log(`Backup written: ${result.file}`);
  console.log(`Rows: ${JSON.stringify(result.counts)}  encrypted: ${result.encrypted}  sha256: ${result.sha256}`);
  if (!result.encrypted) console.warn('[WARN] BACKUP_ENCRYPTION_KEY is not set: the backup contains password hashes and phone numbers in plain text.');
}

if (require.main === module) {
  main().catch((err) => { console.error('BACKUP FAILED:', err.message); process.exit(1); });
}

module.exports = { runBackup, decryptBundle, encryptBundle, TABLES };
