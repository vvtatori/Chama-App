const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

process.env.SESSION_SECRET = 'test-secret-that-is-long-enough-for-the-digest-function-1234567890';

const { openDatabase, getDatabase, closeDatabase } = require('../src/db/database');
const auditLog = require('../src/audit');
const { buildReport, formatReport, readOptions } = require('../scripts/audit');
const { seedDatabase } = require('../scripts/seed');

let accounts;

test.before(() => {
  openDatabase(':memory:');
});

test.after(() => {
  closeDatabase();
});

test.beforeEach(async () => {
  accounts = await seedDatabase({ reset: true });
  getDatabase().exec('DELETE FROM audit_events'); // start every test with an empty log
});

const LONG_AGO = '2000-01-01T00:00:00.000Z';

function addEvents(count, event) {
  for (let number = 0; number < count; number += 1) {
    auditLog.writeAuditEvent(event);
  }
}

test('TC-FR-11: events are counted by action and outcome', () => {
  addEvents(3, { action: 'sign-in', outcome: 'success', actorUserId: accounts.jane.id, target: 'credentials' });
  addEvents(1, { action: 'contribution-read', outcome: 'success', actorUserId: accounts.jane.id, target: 'list' });

  const report = buildReport(getDatabase(), LONG_AGO);
  const signIns = report.counts.find((row) => row.action === 'sign-in' && row.outcome === 'success');

  assert.strictEqual(signIns.total, 3);
  assert.strictEqual(report.counts.length, 2);
  assert.deepStrictEqual(report.alerts, []);
});

test('TC-FR-11: events before the window are left out', () => {
  addEvents(2, { action: 'sign-in', outcome: 'success', actorUserId: accounts.jane.id, target: 'credentials' });

  const report = buildReport(getDatabase(), '2999-01-01T00:00:00.000Z');

  assert.deepStrictEqual(report.counts, []);
  assert.ok(formatReport(report).includes('No events in this period.'));
});

test('TC-SR-10: five failed sign-ins for one account raise an alert, four do not', () => {
  const failure = { action: 'sign-in', outcome: 'failure', affectedUserId: accounts.jane.id, target: 'credentials' };

  addEvents(4, failure);
  assert.strictEqual(buildReport(getDatabase(), LONG_AGO).alerts.length, 0);

  addEvents(1, failure);
  const alerts = buildReport(getDatabase(), LONG_AGO).alerts;
  assert.strictEqual(alerts.length, 1);
  assert.ok(alerts[0].includes(`#${accounts.jane.id}`));
});

test('TC-SR-10: ten failed sign-ins for unknown emails raise an alert', () => {
  addEvents(10, { action: 'sign-in', outcome: 'failure', target: 'credentials' });

  const alerts = buildReport(getDatabase(), LONG_AGO).alerts;

  assert.strictEqual(alerts.length, 1);
  assert.ok(alerts[0].includes('no account'));
});

test('TC-SR-10: a member who is denied three times is flagged for probing', () => {
  addEvents(3, { action: 'contribution-read', outcome: 'denied', actorUserId: accounts.jane.id, target: 'history' });

  const alerts = buildReport(getDatabase(), LONG_AGO).alerts;

  assert.strictEqual(alerts.length, 1);
  assert.ok(alerts[0].includes('probing'));
});

test('TC-SR-10: rate-limit blocks and repeated rejected forms are flagged', () => {
  addEvents(1, { action: 'sign-in', outcome: 'denied', target: 'rate-limited' });
  addEvents(1, { action: 'password-reset-request', outcome: 'denied', target: 'rate-limited' });
  addEvents(5, { action: 'contribution-create', outcome: 'rejected', actorUserId: accounts.treasurer.id, target: 'contribution' });

  const alerts = buildReport(getDatabase(), LONG_AGO).alerts.join('\n');

  assert.ok(alerts.includes('sign-in attempt(s) were blocked'));
  assert.ok(alerts.includes('password reset request(s) were blocked'));
  assert.ok(alerts.includes('rejected forms'));
});

test('TC-SR-10: a failure recorded by the app itself is flagged', () => {
  addEvents(1, { action: 'password-reset-request', outcome: 'failure', affectedUserId: accounts.jane.id, target: 'outbox' });

  const alerts = buildReport(getDatabase(), LONG_AGO).alerts;

  assert.strictEqual(alerts.length, 1);
  assert.ok(alerts[0].includes('outbox'));
});

test('the printed report names no email address and no password', () => {
  addEvents(5, { action: 'sign-in', outcome: 'failure', affectedUserId: accounts.jane.id, target: 'credentials' });

  const text = formatReport(buildReport(getDatabase(), LONG_AGO));

  assert.ok(!text.includes('@'));
  assert.ok(!text.includes(accounts.jane.password));
});

test('readOptions accepts good values and refuses bad ones', () => {
  assert.strictEqual(readOptions(['--hours', '6']).hours, 6);
  assert.strictEqual(readOptions(['--db', 'other.db']).databasePath, 'other.db');
  assert.strictEqual(readOptions([]).hours, 24);

  assert.throws(() => readOptions(['--hours', 'abc']));
  assert.throws(() => readOptions(['--hours', '-3']));
  assert.throws(() => readOptions(['--hours', '99999']));
  assert.throws(() => readOptions(['--delete']));
});

test('the command line script opens the file read-only and prints the report', () => {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'chamaledger-audit-'));
  const filePath = path.join(folder, 'report.db');

  // Build a small database file by hand, with only the table the report reads.
  const { DatabaseSync } = require('node:sqlite');
  const fileDatabase = new DatabaseSync(filePath);
  fileDatabase.exec(
    `CREATE TABLE audit_events (id INTEGER PRIMARY KEY, occurred_at TEXT, action TEXT, outcome TEXT,
       actor_user_id INTEGER, affected_user_id INTEGER, contribution_id INTEGER, target TEXT);
     INSERT INTO audit_events (occurred_at, action, outcome, target)
       VALUES (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'sign-in', 'success', 'credentials');`
  );
  fileDatabase.close();

  try {
    const output = execFileSync(process.execPath, [path.join(__dirname, '..', 'scripts', 'audit.js'), '--db', filePath], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore']
    });

    assert.ok(output.includes('sign-in'));
    assert.ok(output.includes('Alerts: none'));
  } finally {
    fs.rmSync(folder, { recursive: true, force: true });
  }
});

test('the command line script exits with an error for a missing database', () => {
  assert.throws(
    () => execFileSync(process.execPath, [path.join(__dirname, '..', 'scripts', 'audit.js'), '--db', '/nonexistent/none.db'], { stdio: 'ignore' }),
    (error) => error.status === 1
  );
});
