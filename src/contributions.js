const { getDatabase, runInTransaction } = require('./db/database');
const auditLog = require('./audit');
const { RuleError } = require('./errors');

// ---------------------------------------------------------------------------
// Helpers shared by the functions below
// ---------------------------------------------------------------------------

// The small JSON copy of a contribution that is saved in the history table.
// The same fields in the same order are used every time, so two snapshots can be compared.
function buildSnapshot(row) {
  return {
    amountMinor: row.amount_minor,
    paymentDate: row.payment_date,
    period: row.contribution_period,
    method: row.payment_method,
    reference: row.reference,
    note: row.note,
    status: row.status
  };
}

// Stops unless the person is the treasurer. The route has already checked this, but the
// ledger checks again so it stays safe if other code ever calls these functions (SR-01).
function requireTreasurer(database, userId) {
  const treasurer = database.prepare("SELECT id FROM users WHERE id = ? AND role = 'treasurer'").get(userId);

  if (!treasurer) {
    throw new RuleError('not-treasurer', 'Only the treasurer can change the ledger.');
  }
}

// ---------------------------------------------------------------------------
// Creating a contribution
// ---------------------------------------------------------------------------

// Saves the contribution, its first history entry and its success audit event.
// It must be called inside a transaction so the three writes succeed or fail together.
// Returns the new contribution ID.
function insertContribution(actorUserId, data) {
  const database = getDatabase();

  requireTreasurer(database, actorUserId);

  const member = database.prepare("SELECT id FROM users WHERE id = ? AND role = 'member'").get(data.memberId);
  if (!member) {
    throw new RuleError('member-not-found', 'That member does not exist.');
  }

  const insertResult = database
    .prepare(
      `INSERT INTO contributions
         (member_id, recorded_by, amount_minor, payment_date, contribution_period, payment_method, reference, note)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      data.memberId,
      actorUserId,
      data.amountMinor,
      data.paymentDate,
      data.period,
      data.method,
      data.reference,
      data.note
    );

  const contributionId = Number(insertResult.lastInsertRowid);
  const newRow = database.prepare('SELECT * FROM contributions WHERE id = ?').get(contributionId);

  database
    .prepare(
      `INSERT INTO contribution_history (contribution_id, action, changed_by, reason, previous_snapshot, new_snapshot)
       VALUES (?, 'create', ?, '', NULL, ?)`
    )
    .run(contributionId, actorUserId, JSON.stringify(buildSnapshot(newRow)));

  auditLog.writeAuditEvent({
    action: 'contribution-create',
    outcome: 'success',
    actorUserId,
    affectedUserId: data.memberId,
    contributionId,
    target: 'contribution'
  });

  return contributionId;
}

// Records a payment. If any of the three writes fails, none of them are kept (NFR-04).
function createContribution(actorUserId, data) {
  return runInTransaction(() => insertContribution(actorUserId, data));
}

// ---------------------------------------------------------------------------
// Reading contributions
// ---------------------------------------------------------------------------
// These only read. Who is allowed to see what is decided by the routes (SR-01).
// Every value is passed to SQL as a bound parameter, never joined into the text (SR-06).

// One contribution with the member's name, or undefined if there is none with that ID.
function findContribution(contributionId) {
  return getDatabase()
    .prepare(
      `SELECT contributions.*, users.full_name AS member_name
       FROM contributions
       JOIN users ON users.id = contributions.member_id
       WHERE contributions.id = ?`
    )
    .get(contributionId);
}

// Newest payment first. Pass a member ID for one member's rows, or null for the whole group.
function listContributions(memberId = null) {
  const database = getDatabase();

  if (memberId === null) {
    return database
      .prepare(
        `SELECT contributions.*, users.full_name AS member_name
         FROM contributions
         JOIN users ON users.id = contributions.member_id
         ORDER BY contributions.payment_date DESC, contributions.id DESC`
      )
      .all();
  }

  return database
    .prepare(
      `SELECT contributions.*, users.full_name AS member_name
       FROM contributions
       JOIN users ON users.id = contributions.member_id
       WHERE contributions.member_id = ?
       ORDER BY contributions.payment_date DESC, contributions.id DESC`
    )
    .all(memberId);
}

// The active total in cents. Voided entries are left out. The total is worked out fresh
// each time from the rows, never stored, so it cannot drift out of step.
function sumActiveContributions(memberId = null) {
  const database = getDatabase();

  if (memberId === null) {
    return database
      .prepare("SELECT COALESCE(SUM(amount_minor), 0) AS total FROM contributions WHERE status = 'active'")
      .get().total;
  }

  return database
    .prepare("SELECT COALESCE(SUM(amount_minor), 0) AS total FROM contributions WHERE status = 'active' AND member_id = ?")
    .get(memberId).total;
}

// Every history entry for one contribution, oldest first, with the name of who made it.
function listHistory(contributionId) {
  return getDatabase()
    .prepare(
      `SELECT contribution_history.*, users.full_name AS changed_by_name
       FROM contribution_history
       JOIN users ON users.id = contribution_history.changed_by
       WHERE contribution_history.contribution_id = ?
       ORDER BY contribution_history.id ASC`
    )
    .all(contributionId);
}

// The members the treasurer can choose from when recording a payment.
function listMembers() {
  return getDatabase().prepare("SELECT id, full_name FROM users WHERE role = 'member' ORDER BY full_name").all();
}

module.exports = {
  buildSnapshot,
  requireTreasurer,
  insertContribution,
  createContribution,
  findContribution,
  listContributions,
  sumActiveContributions,
  listHistory,
  listMembers
};
