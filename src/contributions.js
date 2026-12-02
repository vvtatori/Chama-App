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

module.exports = {
  buildSnapshot,
  requireTreasurer,
  insertContribution,
  createContribution
};
