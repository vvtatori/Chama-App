const test = require('node:test');
const assert = require('node:assert');

process.env.SESSION_SECRET = 'test-secret-that-is-long-enough-for-the-digest-function-1234567890';

const { openDatabase, getDatabase, closeDatabase } = require('../src/db/database');
const auditLog = require('../src/audit');
const contributions = require('../src/contributions');
const { RuleError } = require('../src/errors');
const { seedDatabase } = require('../scripts/seed');

// Every test starts from the same fixtures: a treasurer, Jane with KES 5,000.00 and
// John with KES 2,000.00, so the group starts at KES 7,000.00.
let accounts;

test.before(() => {
  openDatabase(':memory:');
});

test.after(() => {
  closeDatabase();
});

test.beforeEach(async () => {
  accounts = await seedDatabase({ reset: true });
});

function countRows(tableName) {
  return getDatabase().prepare(`SELECT COUNT(*) AS total FROM ${tableName}`).get().total;
}

// Runs a function while the audit writer is broken, then puts it back.
function withBrokenAuditWriter(work) {
  const originalWriter = auditLog.writeAuditEvent;
  auditLog.writeAuditEvent = () => {
    throw new Error('forced audit failure');
  };

  try {
    return work();
  } finally {
    auditLog.writeAuditEvent = originalWriter;
  }
}

function validData(memberId) {
  return { memberId, amountMinor: 125050, paymentDate: '2026-12-01', period: '2026-11', method: 'cash', reference: 'R1', note: 'late' };
}

// ---------------------------------------------------------------------------
// Stage 4: seed data and recording a contribution
// ---------------------------------------------------------------------------

test('seed: creates the treasurer, two members and their two contributions', () => {
  assert.strictEqual(countRows('users'), 3);
  assert.strictEqual(countRows('contributions'), 2);
  assert.strictEqual(countRows('contribution_history'), 2);
  assert.strictEqual(accounts.treasurer.role, 'treasurer');
  assert.strictEqual(accounts.jane.role, 'member');
});

test('seed: running it twice adds nothing', async () => {
  const result = await seedDatabase();

  assert.strictEqual(result.alreadySeeded, true);
  assert.strictEqual(countRows('users'), 3);
  assert.strictEqual(countRows('contributions'), 2);
});

test('seed: stores hashes, never the demo passwords', () => {
  const rows = getDatabase().prepare('SELECT password_hash FROM users').all();

  for (const row of rows) {
    assert.ok(row.password_hash.startsWith('scrypt$'));
    assert.ok(!row.password_hash.includes('demo-password'));
  }
});

test('TC-FR-06: the treasurer records a contribution with an ID, actor and timestamp', () => {
  const contributionId = contributions.createContribution(accounts.treasurer.id, validData(accounts.jane.id));
  const row = getDatabase().prepare('SELECT * FROM contributions WHERE id = ?').get(contributionId);

  assert.strictEqual(row.member_id, accounts.jane.id);
  assert.strictEqual(row.recorded_by, accounts.treasurer.id);
  assert.strictEqual(row.amount_minor, 125050);
  assert.strictEqual(row.status, 'active');
  assert.strictEqual(row.version, 1);
  assert.match(row.created_at, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
  assert.strictEqual(countRows('contributions'), 3);
});

test('TC-FR-06: recording also saves the first history entry and one success audit event', () => {
  const contributionId = contributions.createContribution(accounts.treasurer.id, validData(accounts.jane.id));
  const history = getDatabase().prepare('SELECT * FROM contribution_history WHERE contribution_id = ?').all(contributionId);
  const events = getDatabase()
    .prepare("SELECT * FROM audit_events WHERE contribution_id = ? AND action = 'contribution-create'")
    .all(contributionId);

  assert.strictEqual(history.length, 1);
  assert.strictEqual(history[0].action, 'create');
  assert.strictEqual(history[0].previous_snapshot, null);
  assert.strictEqual(JSON.parse(history[0].new_snapshot).amountMinor, 125050);
  assert.strictEqual(events.length, 1);
  assert.strictEqual(events[0].outcome, 'success');
  assert.strictEqual(events[0].actor_user_id, accounts.treasurer.id);
  assert.strictEqual(events[0].affected_user_id, accounts.jane.id);
});

test('TC-FR-06: a member that does not exist is rejected and nothing is saved', () => {
  assert.throws(
    () => contributions.createContribution(accounts.treasurer.id, validData(9999)),
    (error) => error instanceof RuleError && error.code === 'member-not-found'
  );
  assert.strictEqual(countRows('contributions'), 2);
  assert.strictEqual(countRows('contribution_history'), 2);
});

test('TC-SR-01: the treasurer account itself cannot be given a contribution', () => {
  assert.throws(
    () => contributions.createContribution(accounts.treasurer.id, validData(accounts.treasurer.id)),
    (error) => error.code === 'member-not-found'
  );
});

test('TC-SR-01: a member cannot record a contribution even if the route check were skipped', () => {
  assert.throws(
    () => contributions.createContribution(accounts.jane.id, validData(accounts.john.id)),
    (error) => error.code === 'not-treasurer'
  );
  assert.strictEqual(countRows('contributions'), 2);
});

test('TC-NFR-04: if the audit write fails, the contribution and its history are rolled back', () => {
  const contributionsBefore = countRows('contributions');
  const historyBefore = countRows('contribution_history');
  const eventsBefore = countRows('audit_events');

  withBrokenAuditWriter(() => {
    assert.throws(() => contributions.createContribution(accounts.treasurer.id, validData(accounts.jane.id)), /forced audit failure/);
  });

  assert.strictEqual(countRows('contributions'), contributionsBefore);
  assert.strictEqual(countRows('contribution_history'), historyBefore);
  assert.strictEqual(countRows('audit_events'), eventsBefore);

  // Once the failure is removed, the same request works and saves one complete change.
  contributions.createContribution(accounts.treasurer.id, validData(accounts.jane.id));
  assert.strictEqual(countRows('contributions'), contributionsBefore + 1);
  assert.strictEqual(countRows('contribution_history'), historyBefore + 1);
});

test('database rules still stop bad data that skipped the app checks', () => {
  assert.throws(() =>
    getDatabase()
      .prepare(
        `INSERT INTO contributions (member_id, recorded_by, amount_minor, payment_date, contribution_period, payment_method)
         VALUES (?, ?, 0, '2026-02-30', '2026-13', 'cheque')`
      )
      .run(accounts.jane.id, accounts.treasurer.id)
  );
});

// ---------------------------------------------------------------------------
// Stage 6: reading contributions
// ---------------------------------------------------------------------------

test('TC-FR-04: a member only gets their own contributions and total', () => {
  const rows = contributions.listContributions(accounts.jane.id);

  assert.strictEqual(rows.length, 1);
  assert.strictEqual(rows[0].member_name, 'Jane Kamau');
  assert.strictEqual(contributions.sumActiveContributions(accounts.jane.id), 500000);
  assert.strictEqual(contributions.sumActiveContributions(accounts.john.id), 200000);
});

test('TC-FR-04: a member with no contributions gets an empty list and a zero total', () => {
  const result = getDatabase()
    .prepare("INSERT INTO users (full_name, email, password_hash, role) VALUES ('New Member', 'new.member@example.com', 'x', 'member')")
    .run();
  const newMemberId = Number(result.lastInsertRowid);

  assert.deepStrictEqual(contributions.listContributions(newMemberId), []);
  assert.strictEqual(contributions.sumActiveContributions(newMemberId), 0);
});

test('TC-FR-05: the group list has both seeded records and the group total is KES 7,000.00', () => {
  const rows = contributions.listContributions(null);

  assert.strictEqual(rows.length, 2);
  assert.strictEqual(contributions.sumActiveContributions(null), 700000);
});

test('TC-FR-06: after recording KES 1,250.50 for Jane the totals add up', () => {
  contributions.createContribution(accounts.treasurer.id, validData(accounts.jane.id));

  assert.strictEqual(contributions.sumActiveContributions(accounts.jane.id), 625050);
  assert.strictEqual(contributions.sumActiveContributions(null), 825050);
});

test('the list is newest payment first', () => {
  contributions.createContribution(accounts.treasurer.id, { ...validData(accounts.jane.id), paymentDate: '2026-12-05' });
  const rows = contributions.listContributions(null);

  assert.strictEqual(rows[0].payment_date, '2026-12-05');
});

test('findContribution returns the member name, or nothing for an unknown ID', () => {
  assert.strictEqual(contributions.findContribution(1).member_name, 'Jane Kamau');
  assert.strictEqual(contributions.findContribution(9999), undefined);
});

test('listHistory returns the first entry with the name of who made it', () => {
  const history = contributions.listHistory(1);

  assert.strictEqual(history.length, 1);
  assert.strictEqual(history[0].action, 'create');
  assert.strictEqual(history[0].changed_by_name, 'Grace Achieng');
});

test('listMembers returns the members but not the treasurer', () => {
  const names = contributions.listMembers().map((member) => member.full_name);

  assert.deepStrictEqual(names, ['Jane Kamau', 'John Mwangi']);
});

test('a search for the apostrophe in a name is safe (bound parameters, SR-06)', () => {
  const result = getDatabase()
    .prepare("INSERT INTO users (full_name, email, password_hash, role) VALUES (?, 'miriam@example.com', 'x', 'member')")
    .run("Miriam O'Brien' OR '1'='1");
  const memberId = Number(result.lastInsertRowid);

  contributions.createContribution(accounts.treasurer.id, validData(memberId));
  const rows = contributions.listContributions(memberId);

  assert.strictEqual(rows.length, 1);
  assert.strictEqual(rows[0].member_name, "Miriam O'Brien' OR '1'='1");
});

// ---------------------------------------------------------------------------
// Stage 7: correcting and voiding
// ---------------------------------------------------------------------------

function newData(overrides = {}) {
  return { amountMinor: 450000, paymentDate: '2026-11-25', period: '2026-11', method: 'bank_transfer', reference: 'BT9', note: 'fixed', ...overrides };
}

function readContribution(contributionId) {
  return getDatabase().prepare('SELECT * FROM contributions WHERE id = ?').get(contributionId);
}

test('TC-FR-07: a correction changes the row, raises the version and keeps the old values in history', () => {
  const before = readContribution(1);

  contributions.correctContribution(accounts.treasurer.id, 1, before.version, newData(), 'Wrong amount entered');

  const after = readContribution(1);
  assert.strictEqual(after.amount_minor, 450000);
  assert.strictEqual(after.version, before.version + 1);
  assert.strictEqual(after.member_id, before.member_id);

  const history = contributions.listHistory(1);
  assert.strictEqual(history.length, 2);
  assert.strictEqual(history[1].action, 'correct');
  assert.strictEqual(history[1].reason, 'Wrong amount entered');
  assert.strictEqual(JSON.parse(history[1].previous_snapshot).amountMinor, before.amount_minor);
  assert.strictEqual(JSON.parse(history[1].new_snapshot).amountMinor, 450000);
});

test('TC-FR-07: a correction is written to the audit log', () => {
  contributions.correctContribution(accounts.treasurer.id, 1, 1, newData(), 'Wrong amount entered');

  const events = getDatabase().prepare("SELECT * FROM audit_events WHERE action = 'contribution-update'").all();
  assert.strictEqual(events.length, 1);
  assert.strictEqual(events[0].outcome, 'success');
  assert.strictEqual(events[0].contribution_id, 1);
  assert.strictEqual(events[0].actor_user_id, accounts.treasurer.id);
});

test('TC-FR-07: a correction without a change is refused', () => {
  const row = readContribution(1);
  const sameData = {
    amountMinor: row.amount_minor, paymentDate: row.payment_date, period: row.contribution_period,
    method: row.payment_method, reference: row.reference, note: row.note
  };

  assert.throws(() => contributions.correctContribution(accounts.treasurer.id, 1, row.version, sameData, 'No real change'), { code: 'no-change' });
  assert.strictEqual(contributions.listHistory(1).length, 1);
});

test('NFR-05: a correction made from an out-of-date form is refused', () => {
  contributions.correctContribution(accounts.treasurer.id, 1, 1, newData(), 'First fix');

  assert.throws(
    () => contributions.correctContribution(accounts.treasurer.id, 1, 1, newData({ amountMinor: 999900 }), 'Second fix from an old form'),
    { code: 'stale-version' }
  );
  assert.strictEqual(readContribution(1).amount_minor, 450000);
});

test('TC-FR-08: voiding keeps the row, removes it from the total and records history', () => {
  contributions.voidContribution(accounts.treasurer.id, 1, 1, 'Paid twice by mistake');

  assert.strictEqual(readContribution(1).status, 'voided');
  assert.strictEqual(contributions.sumActiveContributions(null), 200000);
  assert.strictEqual(contributions.sumActiveContributions(accounts.jane.id), 0);

  const history = contributions.listHistory(1);
  assert.strictEqual(history[1].action, 'void');
  assert.strictEqual(history[1].reason, 'Paid twice by mistake');
});

test('TC-FR-08: a voided contribution cannot be corrected or voided again', () => {
  contributions.voidContribution(accounts.treasurer.id, 1, 1, 'Paid twice by mistake');
  const version = readContribution(1).version;

  assert.throws(() => contributions.correctContribution(accounts.treasurer.id, 1, version, newData(), 'Trying anyway'), { code: 'voided' });
  assert.throws(() => contributions.voidContribution(accounts.treasurer.id, 1, version, 'Again'), { code: 'voided' });
});

test('TC-SR-01: a member cannot correct or void, even by calling the ledger directly', () => {
  assert.throws(() => contributions.correctContribution(accounts.jane.id, 1, 1, newData(), 'Sneaky'), { code: 'not-treasurer' });
  assert.throws(() => contributions.voidContribution(accounts.jane.id, 1, 1, 'Sneaky'), { code: 'not-treasurer' });
  assert.strictEqual(readContribution(1).amount_minor, 500000);
});

test('an unknown contribution gives not-found', () => {
  assert.throws(() => contributions.voidContribution(accounts.treasurer.id, 9999, 1, 'Nothing here'), { code: 'not-found' });
});

test('NFR-04: if the audit event fails, a correction is rolled back completely', () => {
  withBrokenAuditWriter(() => {
    assert.throws(() => contributions.correctContribution(accounts.treasurer.id, 1, 1, newData(), 'Should not stick'), /forced audit failure/);
  });

  assert.strictEqual(readContribution(1).amount_minor, 500000);
  assert.strictEqual(readContribution(1).version, 1);
  assert.strictEqual(contributions.listHistory(1).length, 1);
});

test('NFR-04: if the audit event fails, a void is rolled back completely', () => {
  withBrokenAuditWriter(() => {
    assert.throws(() => contributions.voidContribution(accounts.treasurer.id, 1, 1, 'Should not stick'), /forced audit failure/);
  });

  assert.strictEqual(readContribution(1).status, 'active');
  assert.strictEqual(contributions.listHistory(1).length, 1);
});
