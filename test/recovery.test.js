const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.SESSION_SECRET = 'test-secret-that-is-long-enough-for-the-digest-function-1234567890';
process.env.OUTBOX_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'chamaledger-recovery-'));

const { openDatabase, getDatabase, closeDatabase } = require('../src/db/database');
const auditLog = require('../src/audit');
const recovery = require('../src/recovery');
const outbox = require('../src/outbox');
const { RuleError } = require('../src/errors');
const { seedDatabase } = require('../scripts/seed');

let accounts;

test.before(() => {
  openDatabase(':memory:');
});

test.after(() => {
  closeDatabase();
  fs.rmSync(process.env.OUTBOX_DIR, { recursive: true, force: true });
});

test.beforeEach(async () => {
  accounts = await seedDatabase({ reset: true });
  fs.rmSync(process.env.OUTBOX_DIR, { recursive: true, force: true });
});

function readTokenFromOutbox() {
  const [fileName] = fs.readdirSync(process.env.OUTBOX_DIR);
  const text = fs.readFileSync(path.join(process.env.OUTBOX_DIR, fileName), 'utf8');
  return /\/reset-password\/([A-Za-z0-9_-]{43})/.exec(text)[1];
}

test('TC-FR-13: a link is valid for 15 minutes and not a second longer', () => {
  const start = 1_000_000;
  recovery.requestPasswordReset(accounts.jane.email, start);
  const token = readTokenFromOutbox();

  assert.strictEqual(recovery.isResetLinkValid(token, start + 14 * 60 * 1000), true);
  assert.strictEqual(recovery.isResetLinkValid(token, start + 15 * 60 * 1000), false);
});

test('TC-FR-13: two people using the same link at the same moment, only one succeeds', async () => {
  recovery.requestPasswordReset(accounts.jane.email);
  const token = readTokenFromOutbox();

  const results = await Promise.allSettled([
    recovery.completePasswordReset(token, 'first-long-new-password'),
    recovery.completePasswordReset(token, 'second-long-new-password')
  ]);

  const succeeded = results.filter((result) => result.status === 'fulfilled');
  const refused = results.filter((result) => result.status === 'rejected');

  assert.strictEqual(succeeded.length, 1);
  assert.strictEqual(refused.length, 1);
  assert.ok(refused[0].reason instanceof RuleError);
});

test('NFR-04: if the audit event fails, the password is not changed and the link stays usable', async () => {
  recovery.requestPasswordReset(accounts.jane.email);
  const token = readTokenFromOutbox();
  const hashBefore = getDatabase().prepare('SELECT password_hash FROM users WHERE id = ?').get(accounts.jane.id).password_hash;

  const originalWriter = auditLog.writeAuditEvent;
  auditLog.writeAuditEvent = () => {
    throw new Error('forced audit failure');
  };

  try {
    await assert.rejects(() => recovery.completePasswordReset(token, 'first-long-new-password'), /forced audit failure/);
  } finally {
    auditLog.writeAuditEvent = originalWriter;
  }

  const hashAfter = getDatabase().prepare('SELECT password_hash FROM users WHERE id = ?').get(accounts.jane.id).password_hash;
  assert.strictEqual(hashAfter, hashBefore);
  assert.strictEqual(recovery.isResetLinkValid(token), true);
});

test('if the outbox cannot be written, the request still finishes and the failure is logged', () => {
  // A file where the folder should be makes the folder impossible to create.
  const blocker = path.join(os.tmpdir(), 'chamaledger-not-a-folder-' + Date.now());
  fs.writeFileSync(blocker, 'x');
  const savedFolder = process.env.OUTBOX_DIR;
  process.env.OUTBOX_DIR = path.join(blocker, 'inbox');

  const originalError = console.error;
  console.error = () => {};

  try {
    assert.doesNotThrow(() => recovery.requestPasswordReset(accounts.jane.email));
  } finally {
    console.error = originalError;
    process.env.OUTBOX_DIR = savedFolder;
    fs.rmSync(blocker, { force: true });
  }

  const failure = getDatabase().prepare("SELECT * FROM audit_events WHERE action = 'password-reset-request' AND outcome = 'failure'").all();
  assert.strictEqual(failure.length, 1);
});

test('outbox file names never come from user input', () => {
  const filePath = outbox.writeOutboxMessage({ to: '../../etc/passwd', subject: 'x', body: 'y' });

  assert.strictEqual(path.dirname(filePath), path.resolve(process.env.OUTBOX_DIR));
  assert.match(path.basename(filePath), /^\d+-[0-9a-f]{8}\.txt$/);
});
